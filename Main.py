import argparse
import datetime
import json
import sys

from renga_utils import (
    DEFAULT_HASH_PATH,
    DEFAULT_REPORT_PATH,
    DEFAULT_SNAPSHOT_PATH,
    ENCRYPTION_STATUS_PROP,
    SECURITY_LEVEL_PROP,
    TOP_SECRET_VALUE,
    VULNERABILITY_ISSUE,
    calculate_file_sha256,
    connect_to_renga,
    find_property_ids,
    format_prop_value,
    get_active_project,
    get_object_name,
    get_project_file_path,
    is_encryption_vulnerable,
    read_string_property_any,
    save_canonical_report,
    setup_logger,
)


def collect_model_snapshot(project):
    prop_manager = project.PropertyManager
    sec_pids = find_property_ids(prop_manager, SECURITY_LEVEL_PROP)
    enc_pids = find_property_ids(prop_manager, ENCRYPTION_STATUS_PROP)

    model = project.Model
    model_objects = model.GetObjects()
    objects_list = []

    for i in range(model_objects.Count):
        obj = model_objects.GetByIndex(i)
        if obj is None:
            continue

        obj_id = int(obj.Id)
        obj_name = get_object_name(obj)
        sec_assigned, sec_val = read_string_property_any(obj, sec_pids)
        enc_assigned, enc_val = read_string_property_any(obj, enc_pids)

        objects_list.append(
            {
                "id": obj_id,
                "name": obj_name,
                "security_level": sec_val if sec_assigned else None,
                "encryption_status": enc_val if enc_assigned else None,
                "encryption_assigned": bool(enc_assigned),
            }
        )

    objects_list.sort(key=lambda item: item["id"])

    file_path = get_project_file_path(project)
    file_hash = None
    if file_path:
        try:
            file_hash = calculate_file_sha256(file_path)
        except Exception:
            file_hash = None

    return {
        "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "project_file": file_path,
        "project_file_sha256": file_hash,
        "total_objects": len(objects_list),
        "objects": objects_list,
    }


def run_audit_on_project(
    project,
    logger,
    report_path=DEFAULT_REPORT_PATH,
    hash_path=DEFAULT_HASH_PATH,
    snapshot_path=DEFAULT_SNAPSHOT_PATH,
):
    prop_manager = project.PropertyManager
    sec_pids = find_property_ids(prop_manager, SECURITY_LEVEL_PROP)
    enc_pids = find_property_ids(prop_manager, ENCRYPTION_STATUS_PROP)

    top_secret_list = []
    vulnerable_list = []

    if not sec_pids:
        logger.warning(
            "Свойство '%s' отсутствует в проекте. Секретные объекты не найдены.",
            SECURITY_LEVEL_PROP,
        )
    else:
        if not enc_pids:
            logger.warning(
                "Свойство '%s' не зарегистрировано в проекте — все объекты Top_Secret будут отмечены как уязвимые.",
                ENCRYPTION_STATUS_PROP,
            )

        model = project.Model
        model_objects = model.GetObjects()
        total_count = model_objects.Count
        logger.info("Начат обход модели. Всего объектов: %d", total_count)

        for i in range(total_count):
            try:
                obj = model_objects.GetByIndex(i)
                if obj is None:
                    continue

                sec_assigned, sec_val = read_string_property_any(obj, sec_pids)
                if not sec_assigned or sec_val is None:
                    continue

                if sec_val.strip() != TOP_SECRET_VALUE:
                    continue

                obj_id = int(obj.Id)
                obj_name = get_object_name(obj)

                top_secret_list.append({"id": obj_id, "name": obj_name})

                enc_assigned, enc_val = read_string_property_any(obj, enc_pids)
                enc_text = format_prop_value(enc_assigned, enc_val)

                if is_encryption_vulnerable(enc_assigned, enc_val):
                    vulnerable_list.append(
                        {
                            "id": obj_id,
                            "name": obj_name,
                            "issue": VULNERABILITY_ISSUE,
                        }
                    )
                    logger.info(
                        "  [УЯЗВИМ] ID=%d | Имя: %s | %s=%s -> %s",
                        obj_id,
                        obj_name,
                        ENCRYPTION_STATUS_PROP,
                        enc_text,
                        VULNERABILITY_ISSUE,
                    )
                else:
                    logger.info(
                        "  [ЗАЩИЩЕН] ID=%d | Имя: %s | %s=%s",
                        obj_id,
                        obj_name,
                        ENCRYPTION_STATUS_PROP,
                        enc_text,
                    )
            except Exception as exc:
                logger.error("Ошибка при чтении объекта с индексом %d: %s", i, exc)

    top_secret_list.sort(key=lambda item: item["id"])
    vulnerable_list.sort(key=lambda item: item["id"])

    report_data = {
        "top_secret": top_secret_list,
        "vulnerable_objects": vulnerable_list,
    }

    digest = save_canonical_report(report_data, report_path, hash_path)

    logger.info("Найдено объектов %s=%s: %d", SECURITY_LEVEL_PROP, TOP_SECRET_VALUE, len(top_secret_list))
    logger.info("Найдено уязвимых объектов (%s): %d", VULNERABILITY_ISSUE, len(vulnerable_list))
    logger.info("Отчет сохранен: %s", report_path)
    logger.info("Контрольная сумма SHA-256 сохранена в %s: %s", hash_path, digest)

    if snapshot_path:
        try:
            snapshot = collect_model_snapshot(project)
            with open(snapshot_path, "w", encoding="utf-8") as f:
                json.dump(snapshot, f, ensure_ascii=False, indent=2)
            logger.info(
                "Снимок исходной модели сохранен в %s (объектов: %d).",
                snapshot_path,
                snapshot["total_objects"],
            )
        except Exception as exc:
            logger.warning("Не удалось сохранить снимок модели %s: %s", snapshot_path, exc)

    return report_data, digest


def main():
    parser = argparse.ArgumentParser(
        description="Аудит BIM-модели Renga (Этапы 1-3: инвентаризация, уязвимости, SHA-256)."
    )
    parser.add_argument("--report", default=DEFAULT_REPORT_PATH, help="Путь для сохранения report.json")
    parser.add_argument("--hash", default=DEFAULT_HASH_PATH, help="Путь для сохранения report.sha256")
    parser.add_argument(
        "--snapshot",
        default=DEFAULT_SNAPSHOT_PATH,
        help="Путь для снимка модели (для бонусного валидатора)",
    )
    parser.add_argument(
        "--no-snapshot",
        action="store_true",
        help="Не сохранять baseline_snapshot.json",
    )
    args = parser.parse_args()

    logger = setup_logger("audit", "audit.log")
    logger.info("=== Запуск аудита безопасности модели Renga ===")

    app = connect_to_renga(logger)
    if app is None:
        return 1

    project = get_active_project(app, logger)
    if project is None:
        logger.info("Аудит завершен без падения: нет открытого проекта.")
        return 1

    try:
        snapshot_target = None if args.no_snapshot else args.snapshot
        run_audit_on_project(
            project,
            logger,
            report_path=args.report,
            hash_path=args.hash,
            snapshot_path=snapshot_target,
        )
        logger.info("=== Аудит успешно завершен ===")
        return 0
    except Exception as exc:
        logger.error("Непредвиденная ошибка во время аудита: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())