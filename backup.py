import argparse
import datetime
import json
import os
import shutil
import sys

from renga_utils import (
    BACKUPS_DIR,
    calculate_file_sha256,
    connect_to_renga,
    get_active_project,
    get_project_file_path,
    setup_logger,
)

INDEX_FILENAME = "backups_index.json"


def _load_index(backups_dir):
    index_path = os.path.join(backups_dir, INDEX_FILENAME)
    if not os.path.isfile(index_path):
        return []
    try:
        with open(index_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
    except Exception:
        pass
    return []


def _save_index(backups_dir, entries):
    os.makedirs(backups_dir, exist_ok=True)
    index_path = os.path.join(backups_dir, INDEX_FILENAME)
    with open(index_path, "w", encoding="utf-8") as f:
        json.dump(entries, f, ensure_ascii=False, indent=2)


def create_backup_file(model_path, backups_dir=BACKUPS_DIR, logger=None):
    if not model_path or not os.path.isfile(model_path):
        if logger:
            logger.error("Файл модели для резервной копии не найден: %s", model_path)
        return None

    os.makedirs(backups_dir, exist_ok=True)

    abs_source = os.path.abspath(model_path)
    base_name = os.path.basename(abs_source)
    stem, ext = os.path.splitext(base_name)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    backup_name = f"{stem}_{timestamp}{ext}"
    backup_path = os.path.join(backups_dir, backup_name)

    counter = 1
    while os.path.exists(backup_path):
        backup_name = f"{stem}_{timestamp}_{counter}{ext}"
        backup_path = os.path.join(backups_dir, backup_name)
        counter += 1

    try:
        shutil.copy2(abs_source, backup_path)
        digest = calculate_file_sha256(backup_path)
        hash_path = backup_path + ".sha256"
        with open(hash_path, "wb") as f:
            f.write(digest.encode("utf-8"))

        entries = _load_index(backups_dir)
        entries.append(
            {
                "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "original_path": abs_source,
                "backup_file": backup_name,
                "sha256": digest,
                "size_bytes": os.path.getsize(backup_path),
            }
        )
        _save_index(backups_dir, entries)

        if logger:
            logger.info("Создан бэкап: %s (SHA-256: %s)", backup_path, digest)
        return backup_path
    except Exception as exc:
        if logger:
            logger.error("Ошибка при создании резервной копии: %s", exc)
        return None


def create_backup_for_project(project, logger=None, backups_dir=BACKUPS_DIR):
    file_path = get_project_file_path(project)
    if not file_path:
        if logger:
            logger.warning("У открытого проекта нет пути на диске (файл еще не сохранен).")
        return None
    return create_backup_file(file_path, backups_dir=backups_dir, logger=logger)


def list_backups(backups_dir=BACKUPS_DIR):
    entries = _load_index(backups_dir)
    valid_entries = []
    for entry in entries:
        b_path = os.path.join(backups_dir, entry.get("backup_file", ""))
        if os.path.isfile(b_path):
            valid_entries.append(entry)
    return valid_entries


def _select_backup_entry(entries, backup_ref):
    if not entries:
        return None

    if not backup_ref or backup_ref == "latest":
        return entries[-1]

    if str(backup_ref).isdigit():
        idx = int(backup_ref) - 1
        if 0 <= idx < len(entries):
            return entries[idx]
        return None

    for entry in entries:
        if entry.get("backup_file") == backup_ref:
            return entry
    return None


def restore_backup(
    backup_ref="latest",
    target_path=None,
    backups_dir=BACKUPS_DIR,
    use_renga=True,
    logger=None,
):
    entries = list_backups(backups_dir)
    if not entries:
        if logger:
            logger.error("В папке %s нет сохраненных резервных копий.", backups_dir)
        return False

    entry = _select_backup_entry(entries, backup_ref)
    if entry is None:
        if logger:
            logger.error("Резервная копия '%s' не найдена.", backup_ref)
        return False

    backup_path = os.path.join(backups_dir, entry["backup_file"])
    expected_hash = entry.get("sha256", "").strip().lower()
    hash_path = backup_path + ".sha256"

    if os.path.isfile(hash_path):
        try:
            with open(hash_path, "rb") as f:
                expected_hash = f.read().decode("utf-8").strip().lower()
        except Exception as exc:
            if logger:
                logger.error("Не удалось прочитать хеш бэкапа %s: %s", hash_path, exc)
            return False

    actual_hash = calculate_file_sha256(backup_path)
    if expected_hash and actual_hash != expected_hash:
        if logger:
            logger.error(
                "Отказ в откате: файл бэкапа %s поврежден (SHA-256 не совпадает)!",
                backup_path,
            )
        return False

    dest_path = target_path or entry.get("original_path")
    if not dest_path:
        if logger:
            logger.error("Не указан путь назначения для восстановления .rnp.")
        return False

    dest_path = os.path.abspath(dest_path)

    app = None
    reopen_in_renga = False

    if use_renga:
        app = connect_to_renga(logger)
        if app is not None:
            project = get_active_project(app)
            if project is not None:
                try:
                    app.CloseProject(True)
                    reopen_in_renga = True
                    if logger:
                        logger.info("Текущий проект в Renga закрыт для выполнения отката.")
                except Exception as exc:
                    if logger:
                        logger.warning("Не удалось закрыть проект в Renga: %s", exc)

    try:
        shutil.copy2(backup_path, dest_path)
        if logger:
            logger.info("Модель успешно восстановлена из %s -> %s", backup_path, dest_path)
    except Exception as exc:
        if logger:
            logger.error("Ошибка при копировании файла бэкапа: %s", exc)
        return False

    if reopen_in_renga and app is not None:
        try:
            res = app.OpenProject(dest_path)
            if res == 0:
                if logger:
                    logger.info("Восстановленный проект снова открыт в Renga.")
            else:
                if logger:
                    logger.warning(
                        "OpenProject вернул код %s. Откройте файл %s в Renga вручную.",
                        res,
                        dest_path,
                    )
        except Exception as exc:
            if logger:
                logger.warning("Не удалось автоматически открыть проект в Renga: %s", exc)

    return True


def main():
    parser = argparse.ArgumentParser(
        description="Резервное копирование и откат BIM-модели Renga (.rnp)."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_create = subparsers.add_parser("create", help="Создать резервную копию модели")
    p_create.add_argument("--model", default=None, help="Путь к файлу .rnp (если не указан — берется из Renga)")

    subparsers.add_parser("list", help="Показать список доступных резервных копий")

    p_restore = subparsers.add_parser("restore", help="Откатить модель из резервной копии")
    p_restore.add_argument(
        "--backup",
        default="latest",
        help="Имя файла бэкапа, его номер из list или 'latest' (по умолчанию)",
    )
    p_restore.add_argument("--target", default=None, help="Куда восстановить .rnp (по умолчанию — исходный путь)")
    p_restore.add_argument(
        "--no-renga",
        action="store_true",
        help="Восстановить файл на диске без переоткрытия в Renga",
    )

    args = parser.parse_args()
    logger = setup_logger("backup", "backup.log")

    if args.command == "create":
        if args.model:
            path = create_backup_file(args.model, logger=logger)
            return 0 if path else 1

        app = connect_to_renga(logger)
        if app is None:
            return 1
        project = get_active_project(app, logger)
        if project is None:
            return 1
        path = create_backup_for_project(project, logger=logger)
        return 0 if path else 1

    if args.command == "list":
        entries = list_backups()
        if not entries:
            print("Резервных копий пока нет.")
            return 0
        print("Доступные резервные копии:")
        for i, item in enumerate(entries, start=1):
            print(
                f"  {i}. {item['backup_file']} | дата: {item['created_at']} | "
                f"исходник: {item['original_path']} | sha256: {item['sha256'][:12]}..."
            )
        return 0

    if args.command == "restore":
        ok = restore_backup(
            backup_ref=args.backup,
            target_path=args.target,
            use_renga=not args.no_renga,
            logger=logger,
        )
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
