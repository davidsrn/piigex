from piigex.transcript.segments import Segment, TranscriptFormatError


def test_segment_is_frozen_value_object() -> None:
    s = Segment(
        index=0, text="hi", zone="conversation", key_path=(), opaque=False, structural=False
    )
    assert s == Segment(0, "hi", "conversation", (), False, False)
    assert issubclass(TranscriptFormatError, ValueError)
