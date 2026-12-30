import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from detection_lab import evaluate, wow64_warnings, RETURN_CODES
class TestLab(unittest.TestCase):
    def test_example_detected(self):
        spec = json.loads((Path(__file__).parents[1]/"examples"/"example.json").read_text())
        overall, _ = evaluate(spec); self.assertTrue(overall)
    def test_and_logic_one_fail(self):
        spec = {"rules":[{"type":"file","path":"C:\\a.exe"},{"type":"file","path":"C:\\b.exe"}],
                "state":{"files":{"C:\\a.exe":{}}}}
        self.assertFalse(evaluate(spec)[0])
    def test_script_stderr_blocks(self):
        spec = {"rules":[{"type":"script"}], "state":{"script":{"exit_code":0,"stdout":"x","stderr":"boom"}}}
        self.assertFalse(evaluate(spec)[0])
    def test_script_empty_stdout_blocks(self):
        spec = {"rules":[{"type":"script"}], "state":{"script":{"exit_code":0,"stdout":"","stderr":""}}}
        self.assertFalse(evaluate(spec)[0])
    def test_wow64_warning(self):
        w = wow64_warnings({"type":"file","path":"C:\\Windows\\System32\\app.exe"}, 32)
        self.assertTrue(any("WOW64" in x for x in w))
    def test_return_codes(self):
        self.assertIn(3010, RETURN_CODES); self.assertIn(1618, RETURN_CODES)
if __name__ == "__main__": unittest.main()
