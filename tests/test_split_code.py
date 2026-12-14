import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import split_code  # noqa: E402


class TestMh3uSplitCode(unittest.TestCase):
    def test_config_and_symbols_valid(self) -> None:
        cfg = json.loads((ROOT / "config/mh3u_eu/config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["code_size"], 12296192)
        self.assertEqual(len(cfg["code_sha256"]), 64)
        self.assertEqual(len(cfg["units"]), 4)
        syms = split_code.parse_symbols(ROOT / "config/mh3u_eu/symbols.txt")
        self.assertEqual(len(syms), 4)

    def test_arm_elf_emitter(self) -> None:
        fake_text = struct.pack("<II", 0xE92D4010, 0xE8BD8010)
        syms = [{"name": "fn_001001E0", "section": ".text", "vaddr": 0x001001E0, "type": "function", "size": 8}]
        elf = split_code.build_arm_relocatable_elf(fake_text, 0x001001E0, syms)
        self.assertEqual(elf[:4], b"\x7fELF")
        e_type, e_machine = struct.unpack_from("<HH", elf, 16)
        self.assertEqual((e_type, e_machine), (1, 40))
        self.assertIn(b"fn_001001E0\x00", elf)


if __name__ == "__main__":
    unittest.main()
