import json
import logging
import os
import shutil
import tempfile
import unittest

from audit import collect_model_snapshot, run_audit_on_project
from backup import create_backup_file, list_backups, restore_backup
from remediate import run_remediation_on_project
from renga_utils import (
    ENCRYPTION_STATUS_PROP,
    SECURITY_ALERT_MSG,
    SECURITY_LEVEL_PROP,
    TARGET_ENCRYPTION_VALUE,
    TOP_SECRET_VALUE,
    VULNERABILITY_ISSUE,
    canonicalize_json,
    get_active_project,
    save_canonical_report,
    validate_report_schema,
)
from validator import compare_report_with_snapshot, compare_snapshots
from verify import run_verify


class FakeProperty:
    def __init__(self, value=None, has_value=True, fail_on_set=False):
        self._value = value
        self._has_value = has_value
        self._fail_on_set = fail_on_set

    def HasValue(self):
        return self._has_value

    def GetStringValue(self):
        return self._value

    def SetStringValue(self, new_value):
        if self._fail_on_set:
            raise RuntimeError("Имитация ошибки COM при записи свойства")
        self._value = new_value
        self._has_value = True


class FakePropertyContainer:
    def __init__(self, props_dict):
        self._props = props_dict

    def GetS(self, pid):
        return self._props.get(pid)


class FakeModelObject:
    def __init__(self, obj_id, name, props_dict, obj_type_s="{wall-type}"):
        self.Id = obj_id
        self.Name = name
        self.ObjectTypeS = obj_type_s
        self._props = props_dict

    def GetProperties(self):
        return FakePropertyContainer(self._props)


class FakeModelObjectCollection:
    def __init__(self, objects):
        self._objects = list(objects)

    @property
    def Count(self):
        return len(self._objects)

    def GetByIndex(self, index):
        return self._objects[index]

    def GetById(self, obj_id):
        for obj in self._objects:
            if obj.Id == obj_id:
                return obj
        return None


class FakeModel:
    def __init__(self, objects):
        self._objects = objects

    def GetObjects(self):
        return FakeModelObjectCollection(self._objects)


class FakePropertyManager:
    def __init__(self, prop_definitions=None):
        self._defs = list(prop_definitions or [])
        self._assigned = {}

    @property
    def PropertyCount(self):
        return len(self._defs)

    def GetPropertyIdS(self, index):
        return self._defs[index][0]

    def GetPropertyNameS(self, pid):
        for g, name in self._defs:
            if g == pid:
                return name
        return ""

    def GetPropertyTypeS(self, pid):
        return 2

    def RegisterPropertyS(self, pid, name, prop_type):
        self._defs.append((pid, name))

    def IsPropertyAssignedToTypeS(self, pid, type_s):
        return type_s in self._assigned.get(pid, set())

    def AssignPropertyToTypeS(self, pid, type_s):
        self._assigned.setdefault(pid, set()).add(type_s)


class FakeOperation:
    def __init__(self, project):
        self._project = project
        self.started = False
        self.applied = False
        self.rolled_back = False
        self._backup_state = {}

    def Start(self):
        self.started = True
        for obj in self._project.Model._objects:
            self._backup_state[obj.Id] = {
                pid: (prop._value, prop._has_value)
                for pid, prop in obj._props.items()
            }

    def Apply(self):
        self.applied = True

    def Rollback(self):
        self.rolled_back = True
        for obj in self._project.Model._objects:
            saved = self._backup_state.get(obj.Id, {})
            for pid, (val, hv) in saved.items():
                obj._props[pid]._value = val
                obj._props[pid]._has_value = hv


class FakeProject:
    def __init__(self, objects, prop_defs, file_path=None):
        self.Model = FakeModel(objects)
        self.PropertyManager = FakePropertyManager(prop_defs)
        self.FilePath = file_path or ""
        self.last_operation = None

    def HasFile(self):
        return bool(self.FilePath)

    def CreateOperation(self):
        op = FakeOperation(self)
        self.last_operation = op
        return op

    def Save(self):
        return 0


class FakeApp:
    def __init__(self, project=None):
        self.Project = project


class ListHandler(logging.Handler):

    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def make_test_logger(name):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    handler = ListHandler()
    logger.addHandler(handler)
    return logger, handler


class TestRengaSecurityQuest(unittest.TestCase):
    SEC_GUID = "{11111111-1111-1111-1111-111111111111}"
    ENC_GUID = "{22222222-2222-2222-2222-222222222222}"

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="renga_test_")
        self.report_path = os.path.join(self.tmp_dir, "report.json")
        self.hash_path = os.path.join(self.tmp_dir, "report.sha256")
        self.snapshot_path = os.path.join(self.tmp_dir, "baseline_snapshot.json")

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _build_standard_project(self):
        prop_defs = [
            (self.SEC_GUID, SECURITY_LEVEL_PROP),
            (self.ENC_GUID, ENCRYPTION_STATUS_PROP),
        ]
        objects = [
            FakeModelObject(
                100016,
                "Стена: 200.00 мм",
                {self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE)},
            ),
            FakeModelObject(
                100017,
                "Стена: 200.00 мм",
                {
                    self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                    self.ENC_GUID: FakeProperty("", has_value=True),
                },
            ),
            FakeModelObject(
                100019,
                "Стена: 200.00 мм",
                {
                    self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                    self.ENC_GUID: FakeProperty(TARGET_ENCRYPTION_VALUE),
                },
            ),
            FakeModelObject(
                100021,
                "Стена: 200.00 мм",
                {
                    self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                    self.ENC_GUID: FakeProperty(TARGET_ENCRYPTION_VALUE),
                },
            ),
            FakeModelObject(
                100050,
                "Перекрытие: 220.00 мм",
                {self.SEC_GUID: FakeProperty("Public")},
            ),
        ]
        return FakeProject(objects, prop_defs)

    def test_stage1_and_stage2_standard_audit(self):
        project = self._build_standard_project()
        logger, _ = make_test_logger("t_audit_std")

        report, digest = run_audit_on_project(
            project,
            logger,
            report_path=self.report_path,
            hash_path=self.hash_path,
            snapshot_path=self.snapshot_path,
        )

        self.assertEqual([x["id"] for x in report["top_secret"]], [100016, 100017, 100019, 100021])
        self.assertEqual([x["id"] for x in report["vulnerable_objects"]], [100016, 100017])
        self.assertEqual(report["vulnerable_objects"][0]["issue"], VULNERABILITY_ISSUE)
        self.assertEqual(len(digest), 64)

        schema_ok, errors = validate_report_schema(report)
        self.assertTrue(schema_ok, errors)

    def test_stage1_closed_project_and_missing_property(self):
        logger, _ = make_test_logger("t_closed")
        self.assertIsNone(get_active_project(FakeApp(project=None), logger))

        empty_proj = FakeProject([FakeModelObject(1, "Колонна", {})], prop_defs=[])
        report, _ = run_audit_on_project(
            empty_proj,
            logger,
            report_path=self.report_path,
            hash_path=self.hash_path,
            snapshot_path=None,
        )
        self.assertEqual(report, {"top_secret": [], "vulnerable_objects": []})

    def test_stage2_edge_cases_and_fallback_name(self):
        prop_defs = [
            (self.SEC_GUID, SECURITY_LEVEL_PROP),
            (self.ENC_GUID, ENCRYPTION_STATUS_PROP),
        ]
        objects = [
            FakeModelObject(
                10,
                "   ",
                {
                    self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                    self.ENC_GUID: FakeProperty(None, has_value=False),
                },
            ),
            FakeModelObject(
                11,
                "Дверь",
                {
                    self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                    self.ENC_GUID: FakeProperty("nOnE"),
                },
            ),
            FakeModelObject(
                12,
                "Окно",
                {
                    self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                    self.ENC_GUID: FakeProperty("   "),
                },
            ),
        ]
        project = FakeProject(objects, prop_defs)
        logger, _ = make_test_logger("t_edges")

        report, _ = run_audit_on_project(
            project,
            logger,
            report_path=self.report_path,
            hash_path=self.hash_path,
            snapshot_path=None,
        )

        self.assertEqual(report["top_secret"][0]["name"], "Object_10")
        self.assertEqual([x["id"] for x in report["vulnerable_objects"]], [10, 11, 12])

    def test_stage3_canonical_hash_and_tampering_alert(self):
        project = self._build_standard_project()
        logger_a, _ = make_test_logger("t_stage3_a")
        run_audit_on_project(
            project,
            logger_a,
            report_path=self.report_path,
            hash_path=self.hash_path,
            snapshot_path=None,
        )

        with open(self.report_path, "rb") as f:
            raw = f.read()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        parsed = json.loads(raw.decode("utf-8"))
        self.assertEqual(raw.decode("utf-8"), canonicalize_json(parsed))

        logger_v1, _ = make_test_logger("t_stage3_v1")
        self.assertTrue(run_verify(self.report_path, self.hash_path, logger_v1))

        tampered = raw.decode("utf-8").replace("100016", "100999")
        with open(self.report_path, "wb") as f:
            f.write(tampered.encode("utf-8"))

        logger_v2, handler_v2 = make_test_logger("t_stage3_v2")
        self.assertFalse(run_verify(self.report_path, self.hash_path, logger_v2))
        self.assertIn(SECURITY_ALERT_MSG, handler_v2.messages)

    def test_stage4_remediation_and_idempotency(self):
        prop_defs = [
            (self.SEC_GUID, SECURITY_LEVEL_PROP),
            (self.ENC_GUID, ENCRYPTION_STATUS_PROP),
        ]
        obj16 = FakeModelObject(
            100016,
            "Стена: 200.00 мм",
            {
                self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                self.ENC_GUID: FakeProperty(None, has_value=False),
            },
        )
        obj17 = FakeModelObject(
            100017,
            "Стена: 200.00 мм",
            {
                self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                self.ENC_GUID: FakeProperty("None"),
            },
        )
        obj19 = FakeModelObject(
            100019,
            "Стена: 200.00 мм",
            {
                self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                self.ENC_GUID: FakeProperty(TARGET_ENCRYPTION_VALUE),
            },
        )
        project = FakeProject([obj16, obj17, obj19], prop_defs)

        logger_a, _ = make_test_logger("t_s4_a")
        run_audit_on_project(
            project,
            logger_a,
            report_path=self.report_path,
            hash_path=self.hash_path,
            snapshot_path=None,
        )

        logger_r1, handler_r1 = make_test_logger("t_s4_r1")
        ok1, changed1, skipped1 = run_remediation_on_project(
            project,
            logger_r1,
            report_path=self.report_path,
            hash_path=self.hash_path,
            make_backup=False,
        )
        self.assertTrue(ok1)
        self.assertEqual(changed1, 2)
        self.assertEqual(skipped1, 0)
        self.assertTrue(project.last_operation.started)
        self.assertTrue(project.last_operation.applied)
        self.assertEqual(obj16._props[self.ENC_GUID].GetStringValue(), TARGET_ENCRYPTION_VALUE)
        self.assertEqual(obj17._props[self.ENC_GUID].GetStringValue(), TARGET_ENCRYPTION_VALUE)
        self.assertTrue(any("БЫЛО=" in m and "СТАЛО=" in m for m in handler_r1.messages))

        logger_r2, _ = make_test_logger("t_s4_r2")
        ok2, changed2, skipped2 = run_remediation_on_project(
            project,
            logger_r2,
            report_path=self.report_path,
            hash_path=self.hash_path,
            make_backup=False,
        )
        self.assertTrue(ok2)
        self.assertEqual(changed2, 0)
        self.assertEqual(skipped2, 2)

    def test_stage4_refuses_tampered_and_rolls_back_on_error(self):
        prop_defs = [
            (self.SEC_GUID, SECURITY_LEVEL_PROP),
            (self.ENC_GUID, ENCRYPTION_STATUS_PROP),
        ]
        obj16 = FakeModelObject(
            100016,
            "Стена 1",
            {
                self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                self.ENC_GUID: FakeProperty("None"),
            },
        )
        obj17 = FakeModelObject(
            100017,
            "Стена 2",
            {
                self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                self.ENC_GUID: FakeProperty("None", fail_on_set=True),
            },
        )
        project = FakeProject([obj16, obj17], prop_defs)

        logger_a, _ = make_test_logger("t_rb_a")
        run_audit_on_project(
            project,
            logger_a,
            report_path=self.report_path,
            hash_path=self.hash_path,
            snapshot_path=None,
        )

        logger_rb, _ = make_test_logger("t_rb_r")
        ok, _, _ = run_remediation_on_project(
            project,
            logger_rb,
            report_path=self.report_path,
            hash_path=self.hash_path,
            make_backup=False,
        )
        self.assertFalse(ok)
        self.assertFalse(project.last_operation.applied)
        self.assertTrue(project.last_operation.rolled_back)
        self.assertEqual(obj16._props[self.ENC_GUID].GetStringValue(), "None")

        with open(self.report_path, "ab") as f:
            f.write(b" ")
        logger_t, handler_t = make_test_logger("t_tamper_r")
        ok_t, _, _ = run_remediation_on_project(
            project,
            logger_t,
            report_path=self.report_path,
            hash_path=self.hash_path,
            make_backup=False,
        )
        self.assertFalse(ok_t)
        self.assertIn(SECURITY_ALERT_MSG, handler_t.messages)

    def test_stage4_refuses_non_top_secret_object_in_report(self):
        prop_defs = [
            (self.SEC_GUID, SECURITY_LEVEL_PROP),
            (self.ENC_GUID, ENCRYPTION_STATUS_PROP),
        ]
        obj99 = FakeModelObject(
            99,
            "Обычная стена",
            {
                self.SEC_GUID: FakeProperty("Public"),
                self.ENC_GUID: FakeProperty("None"),
            },
        )
        project = FakeProject([obj99], prop_defs)
        fake_report = {
            "top_secret": [{"id": 99, "name": "Обычная стена"}],
            "vulnerable_objects": [
                {"id": 99, "name": "Обычная стена", "issue": VULNERABILITY_ISSUE}
            ],
        }
        save_canonical_report(fake_report, self.report_path, self.hash_path)

        logger, _ = make_test_logger("t_non_ts")
        ok, _, _ = run_remediation_on_project(
            project,
            logger,
            report_path=self.report_path,
            hash_path=self.hash_path,
            make_backup=False,
        )
        self.assertFalse(ok)
        self.assertEqual(obj99._props[self.ENC_GUID].GetStringValue(), "None")

    def test_bonus_backup_and_restore(self):
        fake_rnp = os.path.join(self.tmp_dir, "test_model.rnp")
        backups_dir = os.path.join(self.tmp_dir, "backups")
        original_content = b"RENGA_ORIGINAL_MODEL_BYTES_12345"

        with open(fake_rnp, "wb") as f:
            f.write(original_content)

        logger, _ = make_test_logger("t_backup")
        b_path = create_backup_file(fake_rnp, backups_dir=backups_dir, logger=logger)
        self.assertIsNotNone(b_path)
        self.assertEqual(len(list_backups(backups_dir)), 1)

        with open(fake_rnp, "wb") as f:
            f.write(b"MODIFIED_MODEL_BYTES_99999")

        restored = restore_backup(
            backup_ref="latest",
            target_path=fake_rnp,
            backups_dir=backups_dir,
            use_renga=False,
            logger=logger,
        )
        self.assertTrue(restored)

        with open(fake_rnp, "rb") as f:
            self.assertEqual(f.read(), original_content)

    def test_bonus_validator_detects_extra_objects_and_manual_changes(self):
        project = self._build_standard_project()
        baseline = collect_model_snapshot(project)

        project.Model._objects.append(
            FakeModelObject(
                100999,
                "Левая перегородка",
                {self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE)},
            )
        )
        for obj in project.Model._objects:
            if obj.Id == 100019:
                obj._props[self.ENC_GUID].SetStringValue("None")

        current = collect_model_snapshot(project)
        diff = compare_snapshots(baseline, current)

        self.assertEqual([x["id"] for x in diff["added_objects"]], [100999])
        self.assertEqual([x["id"] for x in diff["modified_objects"]], [100019])

        logger, _ = make_test_logger("t_val")
        orig_report = {
            "top_secret": [
                {"id": 100016, "name": "Стена: 200.00 мм"},
                {"id": 100017, "name": "Стена: 200.00 мм"},
                {"id": 100019, "name": "Стена: 200.00 мм"},
                {"id": 100021, "name": "Стена: 200.00 мм"},
            ],
            "vulnerable_objects": [
                {"id": 100016, "name": "Стена: 200.00 мм", "issue": VULNERABILITY_ISSUE},
                {"id": 100017, "name": "Стена: 200.00 мм", "issue": VULNERABILITY_ISSUE},
            ],
        }
        mismatches = compare_report_with_snapshot(orig_report, current)
        self.assertEqual(len(mismatches), 2)

    def test_duplicate_property_names_in_project(self):
        empty_sec_guid = "{00000000-0000-0000-0000-000000000001}"
        empty_enc_guid = "{00000000-0000-0000-0000-000000000002}"
        prop_defs = [
            (empty_sec_guid, SECURITY_LEVEL_PROP),
            (self.SEC_GUID, SECURITY_LEVEL_PROP),
            (empty_enc_guid, ENCRYPTION_STATUS_PROP),
            (self.ENC_GUID, ENCRYPTION_STATUS_PROP),
        ]
        obj16 = FakeModelObject(
            100016,
            "Стена: 200.00 мм",
            {
                empty_sec_guid: FakeProperty(None, has_value=False),
                self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                empty_enc_guid: FakeProperty(None, has_value=False),
                self.ENC_GUID: FakeProperty("None"),
            },
        )
        obj19 = FakeModelObject(
            100019,
            "Стена: 200.00 мм",
            {
                empty_sec_guid: FakeProperty(None, has_value=False),
                self.SEC_GUID: FakeProperty(TOP_SECRET_VALUE),
                empty_enc_guid: FakeProperty(None, has_value=False),
                self.ENC_GUID: FakeProperty(TARGET_ENCRYPTION_VALUE),
            },
        )
        project = FakeProject([obj16, obj19], prop_defs)

        logger_a, _ = make_test_logger("t_dup_a")
        report, _ = run_audit_on_project(
            project,
            logger_a,
            report_path=self.report_path,
            hash_path=self.hash_path,
            snapshot_path=None,
        )
        self.assertEqual([x["id"] for x in report["top_secret"]], [100016, 100019])
        self.assertEqual([x["id"] for x in report["vulnerable_objects"]], [100016])

        logger_r, _ = make_test_logger("t_dup_r")
        ok, changed, _ = run_remediation_on_project(
            project,
            logger_r,
            report_path=self.report_path,
            hash_path=self.hash_path,
            make_backup=False,
        )
        self.assertTrue(ok)
        self.assertEqual(changed, 1)
        self.assertEqual(obj16._props[self.ENC_GUID].GetStringValue(), TARGET_ENCRYPTION_VALUE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
