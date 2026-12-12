import argparse
import sys
import uuid

from backup import create_backup_for_project
from renga_utils import (
    DEFAULT_HASH_PATH,
    DEFAULT_REPORT_PATH,
    ENCRYPTION_STATUS_PROP,
    FALLBACK_PROPERTY_TYPE_STRING,
    SECURITY_LEVEL_PROP,
    TARGET_ENCRYPTION_VALUE,
    TOP_SECRET_VALUE,
    connect_to_renga,
    find_property_ids,
    format_prop_value,
    get_active_project,
    get_object_name,
    read_string_property,
    read_string_property_any,
    resolve_active_property_id,
    setup_logger,
    validate_report_schema,
    verify_report_integrity,
)


def _format_new_guid(sample_guid):
    raw = str(uuid.uuid4())
    if sample_guid and str(sample_guid).startswith("{"):
        return "{" + raw + "}"
    return raw


def _safe_rollback(operation, logger):
    if operation is None:
        return
    rollback_fn = getattr(operation, "Rollback", None)
    if callable(rollback_fn):
        try:
            rollback_fn()
            logger.info("Транзакция IOperation откачена (Rollback).")
        except Exception as rb_exc:
            logger.warning("Не удалось вызвать Rollback(): %s", rb_exc)
    else:
        logger.info("Транзакция IOperation не применена (Apply не вызывался).")


def run_remediation_on_project(
    project,
    logger,
    report_path=DEFAULT_REPORT_PATH,
    hash_path=DEFAULT_HASH_PATH,
    make_backup=True,
    save_project=False,
):
    integrity_ok, report_data, _, _ = verify_report_integrity(
        report_path=report_path,
        hash_path=hash_path,
        logger=logger,
        strict_raw=True,
    )
    if not integrity_ok:
        logger.error("Отказ в выполнении: отчет не прошел проверку целостности SHA-256.")
        return False, 0, 0

    schema_ok, schema_errors = validate_report_schema(report_data)
    if not schema_ok:
        logger.error("Отказ в выполнении: нарушена схема report.json:")
        for err in schema_errors:
            logger.error("  - %s", err)
        return False, 0, 0

    vulnerable_items = report_data["vulnerable_objects"]
    if not vulnerable_items:
        logger.info("В отчете нет уязвимых объектов. Изменения не требуются.")
        return True, 0, 0

    try:
        prop_manager = project.PropertyManager
        model = project.Model
        model_objects = model.GetObjects()
    except Exception as exc:
        logger.error("Ошибка COM при доступе к модели или PropertyManager: %s", exc)
        return False, 0, 0

    sec_pids = find_property_ids(prop_manager, SECURITY_LEVEL_PROP)
    if not sec_pids:
        logger.error(
            "Отказ в выполнении: в проекте отсутствует свойство '%s'.",
            SECURITY_LEVEL_PROP,
        )
        return False, 0, 0

    sec_pid = resolve_active_property_id(project, SECURITY_LEVEL_PROP) or sec_pids[0]
    enc_pid = resolve_active_property_id(project, ENCRYPTION_STATUS_PROP)

    validated_targets = []
    for item in vulnerable_items:
        obj_id = item["id"]
        try:
            obj = model_objects.GetById(obj_id)
        except Exception as exc:
            logger.error("Ошибка COM при поиске объекта ID=%d: %s", obj_id, exc)
            return False, 0, 0

        if obj is None:
            logger.error(
                "Отказ в выполнении: объект ID=%d из отчета не найден в текущей модели!",
                obj_id,
            )
            return False, 0, 0

        sec_assigned, sec_val = read_string_property_any(obj, sec_pids)
        if not sec_assigned or sec_val is None or sec_val.strip() != TOP_SECRET_VALUE:
            logger.error(
                "Отказ в выполнении: у объекта ID=%d свойство %s=%s (ожидалось '%s').",
                obj_id,
                SECURITY_LEVEL_PROP,
                format_prop_value(sec_assigned, sec_val),
                TOP_SECRET_VALUE,
            )
            return False, 0, 0

        enc_assigned, enc_val = read_string_property(obj, enc_pid)
        validated_targets.append(
            {
                "id": obj_id,
                "name": get_object_name(obj),
                "obj": obj,
                "enc_assigned": enc_assigned,
                "enc_val": enc_val,
            }
        )

    to_update = []
    skipped_count = 0

    for target in validated_targets:
        old_val = target["enc_val"]
        if target["enc_assigned"] and old_val is not None and old_val.strip() == TARGET_ENCRYPTION_VALUE:
            skipped_count += 1
            logger.info(
                "[ID=%d | %s] %s: БЫЛО=%s -> СТАЛО=\"%s\" (уже исправлено, пропущено)",
                target["id"],
                target["name"],
                ENCRYPTION_STATUS_PROP,
                format_prop_value(True, old_val),
                TARGET_ENCRYPTION_VALUE,
            )
        else:
            to_update.append(target)

    if not to_update:
        logger.info(
            "Повторный запуск: все %d объектов уже имеют %s=%s. Изменений не требуется.",
            skipped_count,
            ENCRYPTION_STATUS_PROP,
            TARGET_ENCRYPTION_VALUE,
        )
        return True, 0, skipped_count

    if make_backup:
        backup_path = create_backup_for_project(project, logger)
        if backup_path:
            logger.info("Перед редактированием создана резервная копия модели: %s", backup_path)
        else:
            logger.warning("Резервная копия не создана (проект еще не сохранен в файл или ошибка копирования).")

    operation = None
    changes_log = []

    try:
        operation = project.CreateOperation()
        if operation is None:
            logger.error("Не удалось создать транзакцию IOperation.")
            return False, 0, skipped_count

        operation.Start()

        if enc_pid is None:
            enc_pid = _format_new_guid(sec_pid)
            try:
                string_prop_type = prop_manager.GetPropertyTypeS(sec_pid)
            except Exception:
                string_prop_type = FALLBACK_PROPERTY_TYPE_STRING
            prop_manager.RegisterPropertyS(enc_pid, ENCRYPTION_STATUS_PROP, string_prop_type)
            logger.info("Зарегистрировано новое свойство '%s' (GUID=%s).", ENCRYPTION_STATUS_PROP, enc_pid)

        for target in to_update:
            obj = target["obj"]
            obj_id = target["id"]
            obj_name = target["name"]
            old_display = format_prop_value(target["enc_assigned"], target["enc_val"])

            props = obj.GetProperties()
            if props is None:
                raise RuntimeError(f"Не удалось получить контейнер свойств объекта ID={obj_id}")

            try:
                prop = props.GetS(enc_pid)
            except Exception:
                prop = None

            if prop is None:
                obj_type_s = obj.ObjectTypeS
                if not prop_manager.IsPropertyAssignedToTypeS(enc_pid, obj_type_s):
                    prop_manager.AssignPropertyToTypeS(enc_pid, obj_type_s)
                props = obj.GetProperties()
                prop = props.GetS(enc_pid)

            if prop is None:
                raise RuntimeError(
                    f"Свойство '{ENCRYPTION_STATUS_PROP}' недоступно у объекта ID={obj_id}"
                )

            prop.SetStringValue(TARGET_ENCRYPTION_VALUE)
            changes_log.append((obj_id, obj_name, old_display, f'"{TARGET_ENCRYPTION_VALUE}"'))

        operation.Apply()
        logger.info("Транзакция IOperation успешно применена (Apply).")

    except Exception as exc:
        logger.error("Ошибка во время транзакции исправления: %s", exc)
        _safe_rollback(operation, logger)
        return False, 0, skipped_count

    for obj_id, obj_name, old_display, new_display in changes_log:
        logger.info(
            "[ID=%d | %s] %s: БЫЛО=%s -> СТАЛО=%s (исправлено)",
            obj_id,
            obj_name,
            ENCRYPTION_STATUS_PROP,
            old_display,
            new_display,
        )

    logger.info(
        "Итог исправления: изменено=%d, пропущено (уже исправлены)=%d.",
        len(changes_log),
        skipped_count,
    )

    if save_project:
        try:
            save_res = project.Save()
            if save_res == 0:
                logger.info("Проект Renga сохранен на диск (project.Save()).")
            else:
                logger.warning("project.Save() вернул код %s. Сохраните модель вручную (Ctrl+S).", save_res)
        except Exception as exc:
            logger.warning("Не удалось автоматически сохранить проект: %s", exc)
    else:
        logger.info(
            "Изменения применены в открытой модели Renga. Сохраните файл (Ctrl+S) или запустите с --save."
        )

    return True, len(changes_log), skipped_count


def main():
    parser = argparse.ArgumentParser(
        description="Безопасное исправление уязвимостей в Renga (Этап 4)."
    )
    parser.add_argument("--report", default=DEFAULT_REPORT_PATH, help="Путь к report.json")
    parser.add_argument("--hash", default=DEFAULT_HASH_PATH, help="Путь к report.sha256")
    parser.add_argument(
        "--no-backup",
        action="store_true",
        help="Не создавать автоматическую резервную копию .rnp перед изменением",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Автоматически сохранить файл проекта .rnp после исправления",
    )
    args = parser.parse_args()

    logger = setup_logger("remediate", "remediate.log")
    logger.info("=== Запуск модуля безопасного устранения уязвимостей ===")

    app = connect_to_renga(logger)
    if app is None:
        return 1

    project = get_active_project(app, logger)
    if project is None:
        logger.error("Невозможно выполнить исправление: проект в Renga не открыт.")
        return 1

    ok, _, _ = run_remediation_on_project(
        project,
        logger,
        report_path=args.report,
        hash_path=args.hash,
        make_backup=not args.no_backup,
        save_project=args.save,
    )
    if ok:
        logger.info("=== Модуль устранения завершил работу успешно ===")
        return 0

    logger.error("Модуль устранения завершил работу с ошибкой (изменения не применены)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
