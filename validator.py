import argparse
import json
import os
import sys

from audit import collect_model_snapshot
from renga_utils import (
    DEFAULT_HASH_PATH,
    DEFAULT_REPORT_PATH,
    DEFAULT_SNAPSHOT_PATH,
    TOP_SECRET_VALUE,
    VULNERABILITY_ISSUE,
    connect_to_renga,
    get_active_project,
    is_encryption_vulnerable,
    setup_logger,
    validate_report_schema,
    verify_report_integrity,
)


def compare_snapshots(baseline_snapshot, current_snapshot):
    base_map = {obj["id"]: obj for obj in baseline_snapshot.get("objects", [])}
    curr_map = {obj["id"]: obj for obj in current_snapshot.get("objects", [])}

    added_objects = []
    removed_objects = []
    modified_objects = []

    for obj_id in sorted(curr_map.keys()):
        if obj_id not in base_map:
            added_objects.append(curr_map[obj_id])

    for obj_id in sorted(base_map.keys()):
        if obj_id not in curr_map:
            removed_objects.append(base_map[obj_id])

    tracked_fields = ("name", "security_level", "encryption_status", "encryption_assigned")
    for obj_id in sorted(base_map.keys()):
        if obj_id not in curr_map:
            continue
        old_obj = base_map[obj_id]
        new_obj = curr_map[obj_id]

        field_diffs = []
        for field in tracked_fields:
            if old_obj.get(field) != new_obj.get(field):
                field_diffs.append(
                    {
                        "field": field,
                        "before": old_obj.get(field),
                        "after": new_obj.get(field),
                    }
                )
        if field_diffs:
            modified_objects.append(
                {
                    "id": obj_id,
                    "name": new_obj.get("name"),
                    "changes": field_diffs,
                }
            )

    base_hash = baseline_snapshot.get("project_file_sha256")
    curr_hash = current_snapshot.get("project_file_sha256")
    file_hash_changed = bool(base_hash and curr_hash and base_hash != curr_hash)

    return {
        "added_objects": added_objects,
        "removed_objects": removed_objects,
        "modified_objects": modified_objects,
        "file_hash_changed": file_hash_changed,
    }


def compare_report_with_snapshot(report_data, current_snapshot):
    mismatches = []

    expected_top_secret = []
    expected_vulnerable = []

    for obj in current_snapshot.get("objects", []):
        sec_val = obj.get("security_level")
        if sec_val is not None and str(sec_val).strip() == TOP_SECRET_VALUE:
            expected_top_secret.append({"id": obj["id"], "name": obj["name"]})
            enc_assigned = bool(obj.get("encryption_assigned", False))
            enc_val = obj.get("encryption_status")
            if is_encryption_vulnerable(enc_assigned, enc_val):
                expected_vulnerable.append(
                    {
                        "id": obj["id"],
                        "name": obj["name"],
                        "issue": VULNERABILITY_ISSUE,
                    }
                )

    expected_top_secret.sort(key=lambda item: item["id"])
    expected_vulnerable.sort(key=lambda item: item["id"])

    report_ts = sorted(report_data.get("top_secret", []), key=lambda item: item["id"])
    report_vuln = sorted(report_data.get("vulnerable_objects", []), key=lambda item: item["id"])

    if report_ts != expected_top_secret:
        mismatches.append(
            f"Список top_secret в отчете ({len(report_ts)} шт.) не совпадает с текущей моделью ({len(expected_top_secret)} шт.)."
        )

    if report_vuln != expected_vulnerable:
        mismatches.append(
            f"Список vulnerable_objects в отчете ({len(report_vuln)} шт.) не совпадает с текущей моделью ({len(expected_vulnerable)} шт.)."
        )

    return mismatches


def run_validation(
    project=None,
    report_path=DEFAULT_REPORT_PATH,
    hash_path=DEFAULT_HASH_PATH,
    snapshot_path=DEFAULT_SNAPSHOT_PATH,
    report_only=False,
    logger=None,
):
    if logger is None:
        logger = setup_logger("validator", "validator.log")

    all_ok = True
    logger.info("=== Запуск валидатора отчета и модели ===")

    integrity_ok, report_data, _, _ = verify_report_integrity(
        report_path=report_path,
        hash_path=hash_path,
        logger=logger,
        strict_raw=True,
    )
    if not integrity_ok:
        logger.error("[FAIL] Проверка целостности report.json не пройдена.")
        all_ok = False
    else:
        schema_ok, errors = validate_report_schema(report_data)
        if not schema_ok:
            logger.error("[FAIL] Схема report.json некорректна:")
            for err in errors:
                logger.error("  - %s", err)
            all_ok = False
        else:
            logger.info("[OK] Отчет report.json валиден и его SHA-256 совпадает.")

    if report_only or project is None:
        return all_ok

    current_snapshot = collect_model_snapshot(project)
    logger.info("Текущее количество объектов в модели Renga: %d", current_snapshot["total_objects"])

    if not os.path.isfile(snapshot_path):
        logger.warning(
            "Базовый снимок '%s' не найден. Сначала выполните audit.py или validator.py snapshot.",
            snapshot_path,
        )
    else:
        try:
            with open(snapshot_path, "r", encoding="utf-8") as f:
                baseline_snapshot = json.load(f)

            diff = compare_snapshots(baseline_snapshot, current_snapshot)

            if diff["added_objects"]:
                all_ok = False
                logger.warning(
                    "[MODEL DIFF] Обнаружены ДОПОЛНИТЕЛЬНЫЕ объекты (%d шт.):",
                    len(diff["added_objects"]),
                )
                for obj in diff["added_objects"]:
                    logger.warning("  + Новый объект: ID=%d | Имя: %s", obj["id"], obj["name"])
            else:
                logger.info("[OK] Новых (дополнительных) объектов в модели не обнаружено.")

            if diff["removed_objects"]:
                all_ok = False
                logger.warning(
                    "[MODEL DIFF] Обнаружены УДАЛЕННЫЕ объекты (%d шт.):",
                    len(diff["removed_objects"]),
                )
                for obj in diff["removed_objects"]:
                    logger.warning("  - Удален объект: ID=%d | Имя: %s", obj["id"], obj["name"])

            if diff["modified_objects"]:
                all_ok = False
                logger.warning(
                    "[PROP CHANGE] Обнаружены изменения свойств объектов (%d шт.):",
                    len(diff["modified_objects"]),
                )
                for mod in diff["modified_objects"]:
                    for ch in mod["changes"]:
                        logger.warning(
                            "  * ID=%d (%s) | поле '%s': БЫЛО=%r -> СТАЛО=%r",
                            mod["id"],
                            mod["name"],
                            ch["field"],
                            ch["before"],
                            ch["after"],
                        )
            else:
                logger.info("[OK] Свойства объектов совпадают с базовым снимком.")

            if diff["file_hash_changed"]:
                logger.info(
                    "[INFO] Файл .rnp на диске изменился (SHA-256 файла отличается от снимка)."
                )
        except Exception as exc:
            logger.error("Ошибка при сравнении с базовым снимком %s: %s", snapshot_path, exc)
            all_ok = False
    if report_data is not None:
        mismatches = compare_report_with_snapshot(report_data, current_snapshot)
        if mismatches:
            logger.warning("[REPORT DRIFT] Отчет report.json отличается от текущей модели Renga:")
            for msg in mismatches:
                logger.warning("  - %s", msg)
            all_ok = False
        else:
            logger.info("[OK] Отчет report.json полностью соответствует текущей модели Renga.")

    return all_ok


def main():
    parser = argparse.ArgumentParser(
        description="Валидатор отчета report.json и модели Renga (.rnp)."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_snap = subparsers.add_parser("snapshot", help="Сохранить эталонный снимок модели")
    p_snap.add_argument("--snapshot", default=DEFAULT_SNAPSHOT_PATH, help="Путь к файлу снимка")

    p_check = subparsers.add_parser(
        "check",
        help="Проверить report.json и сравнить текущую модель с эталонным снимком",
    )
    p_check.add_argument("--report", default=DEFAULT_REPORT_PATH, help="Путь к report.json")
    p_check.add_argument("--hash", default=DEFAULT_HASH_PATH, help="Путь к report.sha256")
    p_check.add_argument("--snapshot", default=DEFAULT_SNAPSHOT_PATH, help="Путь к baseline_snapshot.json")

    p_rep = subparsers.add_parser("report-only", help="Проверить только report.json без Renga")
    p_rep.add_argument("--report", default=DEFAULT_REPORT_PATH, help="Путь к report.json")
    p_rep.add_argument("--hash", default=DEFAULT_HASH_PATH, help="Путь к report.sha256")

    args = parser.parse_args()
    logger = setup_logger("validator", "validator.log")

    if args.command == "report-only":
        ok = run_validation(
            project=None,
            report_path=args.report,
            hash_path=args.hash,
            report_only=True,
            logger=logger,
        )
        return 0 if ok else 1

    app = connect_to_renga(logger)
    if app is None:
        return 1

    project = get_active_project(app, logger)
    if project is None:
        return 1

    if args.command == "snapshot":
        snapshot = collect_model_snapshot(project)
        with open(args.snapshot, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, ensure_ascii=False, indent=2)
        logger.info(
            "Эталонный снимок модели сохранен в %s (объектов: %d).",
            args.snapshot,
            snapshot["total_objects"],
        )
        return 0

    if args.command == "check":
        ok = run_validation(
            project=project,
            report_path=args.report,
            hash_path=args.hash,
            snapshot_path=args.snapshot,
            report_only=False,
            logger=logger,
        )
        if ok:
            logger.info("=== Валидация пройдена: расхождений не выявлено ===")
            return 0
        logger.warning("=== Валидация выявила расхождения (подробности выше) ===")
        return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
