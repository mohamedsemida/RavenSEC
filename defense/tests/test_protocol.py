import struct
import unittest

from ravensec_defense.protocol import (DECISION_SIZE, EVENT_SIZE, HEADER_SIZE,
                                       MAGIC, POLICY_SIZE, DecisionReply,
                                       DriverEvent, EventFlag, Header,
                                       MessageType, PolicyUpdate, ProtocolError,
                                       pack_heartbeat)


class ProtocolSizeTests(unittest.TestCase):
    def test_sizes_match_protocol_doc(self):
        self.assertEqual(HEADER_SIZE, 24)
        self.assertEqual(EVENT_SIZE, 2112)
        self.assertEqual(DECISION_SIZE, 40)
        self.assertEqual(POLICY_SIZE, 1064)
        self.assertEqual(len(DriverEvent().pack()), 2112)
        self.assertEqual(len(DecisionReply().pack()), 40)
        self.assertEqual(len(PolicyUpdate().pack()), 1064)
        self.assertEqual(len(pack_heartbeat(7)), 24)

    def test_header_layout(self):
        raw = Header(MessageType.EVENT, EVENT_SIZE, request_id=42).pack()
        magic, version, mtype, total, reserved, rid = struct.unpack("<IHHIIQ", raw)
        self.assertEqual((magic, version, mtype, total, rid),
                         (MAGIC, 1, 1, EVENT_SIZE, 42))

    def test_event_roundtrip_unicode_and_nt_path(self):
        event = DriverEvent(request_id=9, timestamp_filetime=133500000000000000,
                            process_id=1234, thread_id=55, operation=3,
                            flags=int(EventFlag.PROTECTED_CANDIDATE | EventFlag.DIRECTORY),
                            desired_access=0x40000000, file_size=98765,
                            path=r"\Device\HarddiskVolume3\Users\test\مستند.docx",
                            target_path=r"\Device\HarddiskVolume3\Users\test\مستند.docx.locked")
        restored = DriverEvent.unpack(event.pack())
        self.assertEqual(restored, event)

    def test_decision_roundtrip_and_risk_clamp(self):
        reply = DecisionReply(request_id=3, action=4, risk_score=250, delay_ms=100)
        restored = DecisionReply.unpack(reply.pack())
        self.assertEqual(restored.action, 4)
        self.assertEqual(restored.risk_score, 100)
        self.assertEqual(restored.delay_ms, 100)

    def test_policy_roundtrip(self):
        update = PolicyUpdate(request_id=1, command=3, process_id=0, action=0,
                             ttl_seconds=60, path=r"C:\Users\test\Documents")
        self.assertEqual(PolicyUpdate.unpack(update.pack()), update)

    def test_rejects_bad_magic_version_and_size(self):
        raw = bytearray(DriverEvent().pack())
        raw[0] ^= 0xFF
        with self.assertRaises(ProtocolError):
            DriverEvent.unpack(bytes(raw))
        raw = bytearray(DriverEvent().pack())
        struct.pack_into("<H", raw, 4, 99)
        with self.assertRaises(ProtocolError):
            DriverEvent.unpack(bytes(raw))
        with self.assertRaises(ProtocolError):
            DriverEvent.unpack(DriverEvent().pack()[:-1])
        with self.assertRaises(ProtocolError):
            DecisionReply.unpack(DriverEvent().pack())

    def test_long_path_truncated_with_nul(self):
        event = DriverEvent(path="C:\\" + "a" * 2000)
        restored = DriverEvent.unpack(event.pack())
        self.assertLessEqual(len(restored.path), 511)


if __name__ == "__main__":
    unittest.main()
