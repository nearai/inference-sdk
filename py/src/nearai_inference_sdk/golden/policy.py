"""Track validity and revocation across reports in one verification."""

from datetime import datetime

from ..utils.errors import verification_failure


def golden_error(reason: str):
    return verification_failure('policy.golden_measurements', {'reason': reason})


class Decision:
    """Track the earliest revocation across reports and downloaded files."""

    def __init__(self, now: datetime):
        self.now = now
        self.first: tuple[datetime, str] | None = None

    def check(self, entry, reason):
        if entry is None or datetime.fromisoformat(entry['valid_from']) > self.now:
            raise golden_error(reason)
        if 'revoked_at' in entry:
            at = datetime.fromisoformat(entry['revoked_at'])
            if self.now >= at:
                raise golden_error(reason)
            if self.first is None or at < self.first[0]:
                self.first = at, reason

    def finish(self, now: datetime):
        if self.first and now >= self.first[0]:
            raise golden_error(self.first[1])
