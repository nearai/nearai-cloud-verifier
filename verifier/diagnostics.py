"""Per-target timings for the optional diagnostic log."""

from time import monotonic

from .report import FAILURES, GATEWAY, INCOMPLETE, valid_model_id

OUTCOMES = FAILURES | INCOMPLETE | {"fetched", "verified"}


class TargetDiagnostics:
    def __init__(self, stream, target, timeout):
        self.stream = stream
        self.target = (
            target if target == GATEWAY or valid_model_id(target) else "unknown"
        )
        self.timeout = timeout
        self.started = monotonic()

    def begin(self, stage, attempt, report=None, *, amd_proxy=False):
        self.stage = stage
        self.attempt = attempt
        self.report = report
        self.amd_proxy = amd_proxy
        self.attempt_started = monotonic()
        self.waiting_for_retry = False

    def record(
        self,
        outcome,
        *,
        report_count=None,
        retry=False,
        deadline=False,
        sdk_timeout=False,
    ):
        """Accept only public outcome codes, never SDK exceptions or evidence."""
        if self.stream is None:
            return
        if outcome not in OUTCOMES:
            outcome = "check_error"
        if sdk_timeout and outcome in INCOMPLETE:
            outcome = "timeout"

        now = monotonic()
        fields = [f"target={self.target}", f"stage={self.stage}"]
        if self.report is not None:
            fields.append(f"report={self.report}")
        if self.amd_proxy:
            fields.append("amd_proxy=true")
        if report_count is not None:
            fields.append(f"reports={report_count}")
        fields.extend(
            [
                f"attempt={self.attempt}",
                f"elapsed_ms={round((now - self.attempt_started) * 1000)}",
                f"target_ms={round((now - self.started) * 1000)}",
                f"outcome={outcome}",
            ]
        )
        if retry:
            fields.append("retry=true")
            self.attempt_started = now
        if self.waiting_for_retry:
            fields.append("waiting_for_retry=true")
        self.waiting_for_retry = retry
        if outcome == "timeout":
            fields.append("source=target_deadline" if deadline else "source=sdk")
            fields.append(f"target_timeout_s={self.timeout}")

        try:
            print(*fields, file=self.stream, flush=True)
        except OSError:
            # A diagnostic write failure must not change verification outcomes.
            self.stream = None
