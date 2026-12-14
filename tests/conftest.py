import os

import pytest


@pytest.fixture(autouse=True)
def no_real_aws(monkeypatch):
    """Nothing here may pick up your own AWS login, even if a test forgets to mock."""
    for name in [name for name in os.environ if name.startswith("AWS_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "FAKEKEYFORTESTS")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fake-password-for-tests")
