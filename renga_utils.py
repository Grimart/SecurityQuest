import hashlib
import json
import logging
import os

SECURITY_LEVEL_PROP = "Security_Level"
TOP_SECRET_VALUE = "Top_Secret"
ENCRYPTION_STATUS_PROP = "Encryption_Status"
TARGET_ENCRYPTION_VALUE = "AES-256"
VULNERABILITY_ISSUE = "Missing Encryption"

SECURITY_ALERT_MSG = "[SECURITY ALERT] Отчет был скомпрометирован!"

DEFAULT_REPORT_PATH = "report.json"
DEFAULT_HASH_PATH = "report.sha256"
DEFAULT_SNAPSHOT_PATH = "baseline_snapshot.json"
LOGS_DIR = "logs"
BACKUPS_DIR = "backups"

FALLBACK_PROPERTY_TYPE_STRING = 2


def setup_logger(logger_name, log_filename):
    os.makedirs(LOGS_DIR, exist_ok=True)
    log_path = os.path.join(LOGS_DIR, log_filename)

    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if logger.handlers:
        logger.handlers.clear()

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(log_path, mode="a", encoding="utf-8")
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


def connect_to_renga(logger=None):
    try:
        import win32com.client
    except ImportError:
        msg = "Библиотека pywin32 не установлена. Выполните: python -m pip install pywin32"
        if logger:
            logger.error(msg)
        else:
            print(msg)
        return None

    prog_id = "Renga.Application.1"

    try:
        app = win32com.client.GetActiveObject(prog_id)
        if logger:
            logger.info("Подключились к запущенному экземпляру Renga (%s).", prog_id)
        return app
    except Exception:
        pass

    try:
        app = win32com.client.Dispatch(prog_id)
        if logger:
            logger.info("Подключились к Renga через Dispatch (%s).", prog_id)
        if getattr(app, "Project", None) is None and not getattr(app, "Visible", True):
            if logger:
                logger.warning(
                    "Открытый проект не найден. Если Renga уже открыта, проверьте, "
                    "что Renga и терминал запущены с одинаковыми правами (оба без администратора или оба с ним)."
                )
            try:
                app.Quit()
            except Exception:
                pass
            return None
        return app
    except Exception as exc:
        msg = (
            "Не удалось подключиться к Renga через COM. "
            "Проверьте, что Renga запущена с теми же правами, что и терминал, "
            "а Python установлен 64-битный. Детали: %s"
        )
        if logger:
            logger.error(msg, exc)
        else:
            print(msg % exc)
        return None


def get_active_project(app, logger=None):
    if app is None:
        return None

    try:
        project = app.Project
    except Exception as exc:
        if logger:
            logger.error("Ошибка при получении проекта из Renga: %s", exc)
        return None

    if project is None:
        if logger:
            logger.warning("Проект в Renga не открыт. Откройте файл .rnp и повторите запуск.")
        return None

    try:
        model = project.Model
    except Exception as exc:
        if logger:
            logger.error("Ошибка при получении 3D-модели проекта: %s", exc)
        return None

    if model is None:
        if logger:
            logger.warning("В открытом проекте не найдена 3D-модель.")
        return None

    return project


def find_property_ids(prop_manager, prop_name):
    if prop_manager is None:
        return []

    found = []
    try:
        count = prop_manager.PropertyCount
        for i in range(count):
            pid = prop_manager.GetPropertyIdS(i)
            name = prop_manager.GetPropertyNameS(pid)
            if name == prop_name:
                found.append(pid)
    except Exception:
        return found

    return found


def find_property_id(prop_manager, prop_name):
    pids = find_property_ids(prop_manager, prop_name)
    return pids[0] if pids else None


def resolve_active_property_id(project, prop_name):
    prop_manager = project.PropertyManager
    pids = find_property_ids(prop_manager, prop_name)
    if not pids:
        return None
    if len(pids) == 1:
        return pids[0]

    counts = {pid: 0 for pid in pids}
    try:
        model_objects = project.Model.GetObjects()
        for i in range(model_objects.Count):
            obj = model_objects.GetByIndex(i)
            if obj is None:
                continue
            for pid in pids:
                assigned, val = read_string_property(obj, pid)
                if assigned and val is not None and str(val).strip() != "":
                    counts[pid] += 1
    except Exception:
        return pids[0]

    best_pid = max(pids, key=lambda pid: counts[pid])
    return best_pid


def prop_has_value(prop):
    if prop is None:
        return False

    try:
        attr = getattr(prop, "HasValue")
        if callable(attr):
            return bool(attr())
        return bool(attr)
    except AttributeError:
        return True
    except Exception:
        return False


def project_has_file(project):
    if project is None:
        return False
    try:
        attr = getattr(project, "HasFile", None)
        if callable(attr):
            return bool(attr())
        if attr is not None:
            return bool(attr)
        file_path = getattr(project, "FilePath", "")
        return bool(file_path and str(file_path).strip())
    except Exception:
        return False


def get_project_file_path(project):
    if not project_has_file(project):
        return None
    try:
        file_path = project.FilePath
        if file_path and str(file_path).strip():
            return str(file_path)
    except Exception:
        pass
    return None


def get_object_name(obj):
    obj_id = int(obj.Id)
    try:
        raw_name = obj.Name
    except Exception:
        raw_name = None

    if raw_name is None or str(raw_name).strip() == "":
        return f"Object_{obj_id}"
    return str(raw_name)


def read_string_property(obj, prop_id):
    if obj is None or not prop_id:
        return False, None

    try:
        props = obj.GetProperties()
        if props is None:
            return False, None

        prop = props.GetS(prop_id)
        if prop is None:
            return False, None
    except Exception:
        return False, None

    try:
        if not prop_has_value(prop):
            return True, None

        try:
            value = prop.GetStringValue()
        except Exception:
            value = prop.GetEnumerationValue()

        if value is None:
            return True, None
        return True, str(value)
    except Exception:
        return True, None


def read_string_property_any(obj, prop_ids):
    if not prop_ids:
        return False, None

    if isinstance(prop_ids, str):
        prop_ids = [prop_ids]

    any_assigned = False
    for pid in prop_ids:
        assigned, value = read_string_property(obj, pid)
        if assigned:
            any_assigned = True
            if value is not None and str(value).strip() != "":
                return True, value

    if any_assigned:
        return True, None
    return False, None


def is_encryption_vulnerable(is_assigned, value):
    if not is_assigned or value is None:
        return True

    cleaned = str(value).strip()
    if cleaned == "" or cleaned.lower() == "none":
        return True

    return False


def format_prop_value(is_assigned, value):
    if not is_assigned:
        return "<не назначено>"
    if value is None:
        return "<пусто>"
    if str(value).strip() == "":
        return "<пустая строка>"
    return f'"{value}"'


def canonicalize_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def calculate_sha256_bytes(raw_bytes):
    return hashlib.sha256(raw_bytes).hexdigest().lower()


def calculate_file_sha256(file_path):
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def calculate_report_sha256(data):
    canonical_str = canonicalize_json(data)
    return calculate_sha256_bytes(canonical_str.encode("utf-8"))


def save_canonical_report(data, report_path=DEFAULT_REPORT_PATH, hash_path=DEFAULT_HASH_PATH):
    canonical_bytes = canonicalize_json(data).encode("utf-8")
    digest = calculate_sha256_bytes(canonical_bytes)

    with open(report_path, "wb") as f:
        f.write(canonical_bytes)

    with open(hash_path, "wb") as f:
        f.write(digest.encode("utf-8"))

    return digest


def validate_report_schema(data):
    errors = []

    if not isinstance(data, dict):
        return False, ["Корневой элемент отчета должен быть JSON-объектом."]

    required_keys = {"top_secret", "vulnerable_objects"}
    if set(data.keys()) != required_keys:
        errors.append(
            f"Ожидались ключи {sorted(required_keys)}, получены {sorted(data.keys())}."
        )
        return False, errors

    top_secret = data["top_secret"]
    vulnerable = data["vulnerable_objects"]

    if not isinstance(top_secret, list):
        errors.append("Поле 'top_secret' должно быть списком.")
    if not isinstance(vulnerable, list):
        errors.append("Поле 'vulnerable_objects' должно быть списком.")

    if errors:
        return False, errors

    top_secret_ids = set()
    for idx, item in enumerate(top_secret):
        if not isinstance(item, dict):
            errors.append(f"Элемент top_secret[{idx}] не является объектом.")
            continue
        if set(item.keys()) != {"id", "name"}:
            errors.append(f"Элемент top_secret[{idx}] имеет неверный набор полей: {list(item.keys())}.")
            continue
        obj_id = item["id"]
        obj_name = item["name"]
        if not isinstance(obj_id, int) or isinstance(obj_id, bool):
            errors.append(f"Элемент top_secret[{idx}]: поле 'id' должно быть целым числом.")
        elif obj_id in top_secret_ids:
            errors.append(f"Повторяющийся ID {obj_id} в top_secret.")
        else:
            top_secret_ids.add(obj_id)

        if not isinstance(obj_name, str) or obj_name.strip() == "":
            errors.append(f"Элемент top_secret[{idx}]: поле 'name' должно быть непустой строкой.")

    vulnerable_ids = set()
    for idx, item in enumerate(vulnerable):
        if not isinstance(item, dict):
            errors.append(f"Элемент vulnerable_objects[{idx}] не является объектом.")
            continue
        if set(item.keys()) != {"id", "name", "issue"}:
            errors.append(
                f"Элемент vulnerable_objects[{idx}] имеет неверный набор полей: {list(item.keys())}."
            )
            continue
        obj_id = item["id"]
        obj_name = item["name"]
        issue = item["issue"]

        if not isinstance(obj_id, int) or isinstance(obj_id, bool):
            errors.append(f"Элемент vulnerable_objects[{idx}]: поле 'id' должно быть целым числом.")
        else:
            if obj_id in vulnerable_ids:
                errors.append(f"Повторяющийся ID {obj_id} в vulnerable_objects.")
            vulnerable_ids.add(obj_id)
            if obj_id not in top_secret_ids:
                errors.append(
                    f"Объект ID={obj_id} из vulnerable_objects отсутствует в top_secret."
                )

        if not isinstance(obj_name, str) or obj_name.strip() == "":
            errors.append(
                f"Элемент vulnerable_objects[{idx}]: поле 'name' должно быть непустой строкой."
            )

        if issue != VULNERABILITY_ISSUE:
            errors.append(
                f"Элемент vulnerable_objects[{idx}]: поле 'issue' должно быть '{VULNERABILITY_ISSUE}', получено '{issue}'."
            )

    return len(errors) == 0, errors


def verify_report_integrity(
    report_path=DEFAULT_REPORT_PATH,
    hash_path=DEFAULT_HASH_PATH,
    logger=None,
    strict_raw=True,
):
    if not os.path.isfile(report_path):
        if logger:
            logger.error("Файл отчета не найден: %s", report_path)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, None, None, None

    if not os.path.isfile(hash_path):
        if logger:
            logger.error("Файл контрольной суммы не найден: %s", hash_path)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, None, None, None

    try:
        with open(hash_path, "rb") as f:
            hash_bytes = f.read()
        if hash_bytes.startswith(b"\xef\xbb\xbf"):
            if logger:
                logger.error("Файл %s содержит UTF-8 BOM.", hash_path)
                logger.error(SECURITY_ALERT_MSG)
            else:
                print(SECURITY_ALERT_MSG)
            return False, None, None, None
        expected_hash = hash_bytes.decode("utf-8").strip().lower()
    except Exception as exc:
        if logger:
            logger.error("Не удалось прочитать файл хеша %s: %s", hash_path, exc)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, None, None, None

    if len(expected_hash) != 64 or any(c not in "0123456789abcdef" for c in expected_hash):
        if logger:
            logger.error("Некорректный формат SHA-256 в файле %s.", hash_path)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, None, None, None

    try:
        with open(report_path, "rb") as f:
            raw_bytes = f.read()
    except Exception as exc:
        if logger:
            logger.error("Не удалось прочитать файл отчета %s: %s", report_path, exc)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, None, None, None

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        if logger:
            logger.error("Файл %s содержит недопустимый UTF-8 BOM.", report_path)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, None, None, None

    try:
        text = raw_bytes.decode("utf-8")
        data = json.loads(text)
    except Exception as exc:
        if logger:
            logger.error("Файл отчета %s поврежден (невалидный UTF-8 или JSON): %s", report_path, exc)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, None, None, None

    canonical_hash = calculate_report_sha256(data)
    raw_hash = calculate_sha256_bytes(raw_bytes)

    hash_ok = (canonical_hash == expected_hash) and (not strict_raw or raw_hash == expected_hash)

    if not hash_ok:
        if logger:
            logger.warning("Ожидаемый SHA-256: %s", expected_hash)
            logger.warning("Фактический SHA-256 (канонический): %s", canonical_hash)
            if strict_raw and raw_hash != canonical_hash:
                logger.warning("Фактический SHA-256 (сырой файл):   %s", raw_hash)
            logger.error(SECURITY_ALERT_MSG)
        else:
            print(SECURITY_ALERT_MSG)
        return False, data, canonical_hash, expected_hash

    return True, data, canonical_hash, expected_hash
