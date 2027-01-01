"""check_codegen.py must report a load folded past a store, and only that."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/build/scripts"))
from check_codegen import bad_folds  # noqa: E402

LOAD = "%42:g8 = LD8go %0:i24, 15 :: (load (s1) from %ir.2, !tbaa !6)"
USE = "BIT8gb %42:g8, 0, implicit-def $f"
FOLDED = "BIT8ob %0:i24, 15, 0, implicit-def $f :: (load (s1) from %ir.2)"


def dump(load: str, middle: str, use: str) -> str:
    return f"""bb.1 (%ir-block.1):
  successors: %bb.2(0x80000000); %bb.2(100.00%)

  {load}
  JQ %bb.2

bb.3 (%ir-block.9):
; predecessors: %bb.2

  {use}

bb.2 (%ir-block.4):
; predecessors: %bb.1, %bb.2
  successors: %bb.2(0x40000000), %bb.3(0x40000000); %bb.2(50.00%), %bb.3(50.00%)

  {middle}
"""


class CheckCodegen(unittest.TestCase):
    def folds(self, middle: str, load: str = LOAD) -> int:
        return len(bad_folds(dump(load, middle, USE), dump("", middle, FOLDED)))

    def test_store_or_call_on_the_way_is_reported(self):
        self.assertEqual(self.folds("LD8og %0:i24, 15, %7:g8 :: (store (s8) into %ir.5)"), 1)
        self.assertEqual(self.folds("CALL24 @memcpy, <regmask $ix>"), 1)
        self.assertEqual(self.folds("CALL24 &memcpy, <regmask $ix>"), 1)

    def test_harmless_folds_are_not(self):
        self.assertEqual(self.folds("%5:r24 = INC24r %4:r24"), 0)
        self.assertEqual(self.folds("CALL24 &_lcmpu, <regmask $ix>"), 0)
        self.assertEqual(self.folds("CALL24 @f, <regmask $ix>", LOAD.replace("(load", "(invariant load")), 0)

    def test_load_that_stays_is_not(self):
        text = dump(LOAD, "CALL24 @f, <regmask $ix>", USE)
        self.assertEqual(bad_folds(text, text), [])


if __name__ == "__main__":
    unittest.main()
