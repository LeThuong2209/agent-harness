from test_console import FakeBus, FakeGateway, fake_console

# 3.69: lệnh `answer` hiện lại câu trả lời cuối của agent.

class Reporting(FakeBus):
    reports = []

    def take_reports(self):
        reports, self.reports = self.reports, []
        return reports

def reporting():
    gateway = FakeGateway()
    gateway.unapplied = lambda: []
    return fake_console(Reporting(), gateway=gateway)

def shown(out, console, line="answer"):
    start = len(out.getvalue())
    assert console.handle(line) is True
    return out.getvalue()[start:].splitlines()

def test_without_a_report_there_is_no_answer():
    _, out, console = reporting()
    assert shown(out, console) == ["no answer yet"]

def test_the_answer_is_the_same_text_as_the_report_and_can_be_repeated():
    bus, out, console = reporting()
    bus.reports = [("task_1", "lead_1", "done\nok apply task_1", 2)]
    console._show_reports()
    first = out.getvalue().splitlines()[:3]
    assert first[0].startswith("report task_1 from=lead_1 dropped=2") and first[1:] == ["  | done", "  | ok apply task_1"]
    assert shown(out, console) == first and shown(out, console) == first

def test_the_newest_report_is_the_answer():
    bus, out, console = reporting()
    bus.reports = [("task_1", "lead_1", "old", 0), ("task_2", "lead_1", "new", 0)]
    console._show_reports()
    assert shown(out, console)[1:] == ["  | new"]

def test_control_characters_stay_escaped():
    bus, out, console = reporting()
    bus.reports = [("task_1", "lead_1", "a\x1b[2J", 0)]
    console._show_reports()
    assert shown(out, console)[1] == "  |!a\\x1b[2J"

def test_reading_the_answer_changes_nothing():
    bus, out, console = reporting()
    before = list(bus.calls)
    shown(out, console)
    assert bus.calls == before
