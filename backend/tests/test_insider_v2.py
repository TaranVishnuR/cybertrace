"""Insider detector v2 and the r5.x / r6.x CERT file layouts."""
from datetime import datetime, timedelta

from cybertrace.cert_format import header_kind, read_file
from cybertrace.insider import Activity, InsiderAnalyzer

START = datetime(2010, 3, 1, 9, 0)


def _workdays(n):
    d, out = START, []
    while len(out) < n:
        if d.weekday() < 5:
            out.append(d)
        d += timedelta(days=1)
    return out


def _analyzer(extra_for_user):
    a = InsiderAnalyzer("dtaa.com")
    days = _workdays(80)
    for d in days:
        a.add(Activity("OWN0001", d, "logon", "PC-OWNER"))             # owner of PC-OWNER
        a.add(Activity("SUS0001", d, "logon", "PC-SUS"))
        a.add(Activity("SUS0001", d + timedelta(hours=1), "email", "PC-SUS",
                       {"to": "colleague@dtaa.com", "from": "sus@dtaa.com", "attachments": "0"}))
    extra_for_user(a, days)
    return a


def _by_user(results):
    return {r["user"]: r for r in results}


def test_job_search_habit_is_context_not_a_flag():
    def habit(a, days):
        for d in days[:10]:  # job sites before there is enough history: fires every day in v1
            for _ in range(3):
                a.add(Activity("SUS0001", d + timedelta(hours=2), "http", "PC-SUS", {"url": "http://www.indeed.com/jobs"}))
    a = _analyzer(habit)
    v1, v2 = _by_user(a.analyse("v1")), _by_user(a.analyse("v2"))
    assert v1["SUS0001"]["flagged"] and v1["SUS0001"]["score"] >= 10
    assert not v2["SUS0001"]["flagged"]
    assert v2["SUS0001"]["score"] == 1.0          # counted once in the 30-day window


def test_p4_other_pc_then_external_mail_only_in_v2():
    def masquerade(a, days):
        d = days[60]
        a.add(Activity("SUS0001", d + timedelta(hours=3), "logon", "PC-OWNER"))
        for i in range(2):
            a.add(Activity("SUS0001", d + timedelta(days=1, hours=4, minutes=i), "email", "PC-OWNER",
                           {"to": "me@gmail.com", "from": "sus@dtaa.com", "attachments": "2"}))
    a = _analyzer(masquerade)
    v1, v2 = _by_user(a.analyse("v1")), _by_user(a.analyse("v2"))
    assert [p["pattern"] for p in v2["SUS0001"]["patterns"]] == ["P4"] and v2["SUS0001"]["flagged"]
    assert "ext_email_attach" not in {i["indicator"] for i in v1["SUS0001"]["indicators"]}
    assert not v1["SUS0001"]["flagged"]


def test_usb_burst_still_flags_in_v2():
    def theft(a, days):
        for d in days[:5]:
            a.add(Activity("SUS0001", d + timedelta(hours=2), "http", "PC-SUS", {"url": "http://www.monster.com/jobs"}))
            a.add(Activity("SUS0001", d + timedelta(hours=2, minutes=1), "http", "PC-SUS", {"url": "http://www.monster.com/jobs"}))
        for i in range(6):
            a.add(Activity("SUS0001", days[40] + timedelta(hours=1, minutes=i), "usb_connect", "PC-SUS"))
    a = _analyzer(theft)
    r = _by_user(a.analyse("v2"))["SUS0001"]
    assert r["flagged"] and "P2" in [p["pattern"] for p in r["patterns"]]


def test_unknown_version_rejected():
    import pytest
    with pytest.raises(ValueError):
        InsiderAnalyzer().analyse("v3")


def test_r5_r6_layouts(tmp_path):
    assert header_kind(["id", "date", "user", "pc", "file_tree", "activity"]) == "logon_or_device"
    assert header_kind(["id", "date", "user", "pc", "url", "activity", "content"]) == "http"
    (tmp_path / "file.csv").write_text(
        "id,date,user,pc,filename,activity,to_removable_media,from_removable_media,content\n"
        "{1},01/04/2010 09:00:00,U1,PC-1,a.doc,File Open,False,False,x\n"
        "{2},01/04/2010 09:01:00,U1,PC-1,b.doc,File Copy,True,False,y\n", encoding="utf-8")
    files = list(read_file(tmp_path / "file.csv"))
    assert [f.detail["filename"] for f in files] == ["b.doc"]       # only copies to removable media
    (tmp_path / "email.csv").write_text(
        "id,date,user,pc,to,cc,bcc,from,activity,size,attachments,content\n"
        "{1},01/04/2010 09:00:00,U1,PC-1,x@dtaa.com,,,u1@dtaa.com,Send,100,1,hi\n"
        "{2},01/04/2010 09:05:00,U1,PC-1,u1@dtaa.com,,,x@dtaa.com,View,100,0,hi\n"
        "{3},01/04/2010 09:06:00,U2,PC-2,u2@dtaa.com,,,u1@dtaa.com,Receive,100,1,hi\n", encoding="utf-8")
    mails = list(read_file(tmp_path / "email.csv"))
    assert len(mails) == 1 and mails[0].detail["attachments"] == "1"   # views / receives skipped
    (tmp_path / "device.csv").write_text(
        "id,date,user,pc,file_tree,activity\n{1},01/04/2010 09:00:00,U1,PC-1,R:\\,Connect\n", encoding="utf-8")
    assert [d.kind for d in read_file(tmp_path / "device.csv")] == ["usb_connect"]


def test_r5_attachment_names_count_as_attachments():
    from cybertrace.insider import attachment_count
    assert attachment_count("2") == 2 and attachment_count("") == 0 and attachment_count(None) == 0
    assert attachment_count("C:\\docs\\plan.doc(42318);C:\\x.pdf(1200)") == 2
    a = InsiderAnalyzer("dtaa.com")
    a.add(Activity("U1", START, "email", "PC-1", {"to": "me@gmail.com", "from": "u1@dtaa.com",
                                                   "attachments": "C:\\plan.doc(42318)"}))
    from cybertrace.insider import IDX
    assert a.days["U1"][START.date()][IDX["emails_ext_attach"]] == 1
