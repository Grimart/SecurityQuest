import argparse
import sys

from renga_utils import (
    DEFAULT_HASH_PATH,
    DEFAULT_REPORT_PATH,
    setup_logger,
    validate_report_schema,
    verify_report_integrity,
)


def run_verify(report_path=DEFAULT_REPORT_PATH, hash_path=DEFAULT_HASH_PATH, logger=None):
    if logger is None:
        logger = setup_logger("verify", "verify.log")

    logger.info("Проверка целостности отчета (%s)", report_path)

    is_ok, data, actual_hash, expected_hash = verify_report_integrity(
        report_path=report_path,
        hash_path=hash_path,
        logger=logger,
        strict_raw=True,
    )

    if not is_ok:
        return False

    schema_ok, errors = validate_report_schema(data)
    if not schema_ok:
        logger.error("Хеш совпал, но схема JSON не соответствует контракту:")
        for err in errors:
            logger.error("  - %s", err)
        return False

    logger.info("Целостность отчета подтверждена (SHA-256 совпадает).")
    logger.info("SHA-256: %s", actual_hash)
    logger.info(
        "Секретных объектов: %d, уязвимых объектов: %d.",
        len(data["top_secret"]),
        len(data["vulnerable_objects"]),
    )
    return True


def main():
    parser = argparse.ArgumentParser(
        description="Проверка целостности report.json с помощью report.sha256 (Этап 3)."
    )
    parser.add_argument("--report", default=DEFAULT_REPORT_PATH, help="Путь к report.json")
    parser.add_argument("--hash", default=DEFAULT_HASH_PATH, help="Путь к report.sha256")
    args = parser.parse_args()

    logger = setup_logger("verify", "verify.log")
    ok = run_verify(report_path=args.report, hash_path=args.hash, logger=logger)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
