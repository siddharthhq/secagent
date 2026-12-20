from secagent.agent.tools import replace_once


def test_crlf_file_stays_crlf_and_multiline_old_text_matches():
    src = "a = 1\r\nb = 2\r\nc = 3\r\n"
    out = replace_once(src, "b = 2\nc = 3", "b = 20\nc = 30")  # model sends \n
    assert out == "a = 1\r\nb = 20\r\nc = 30\r\n"


def test_lf_file_untouched_and_ambiguous_match_reports_count():
    assert replace_once("x\ny\n", "x", "z") == "z\ny\n"
    assert replace_once("x x", "x", "z") == 2
    assert replace_once("x", "q", "z") == 0
