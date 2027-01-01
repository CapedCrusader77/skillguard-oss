import pytest


@pytest.fixture(autouse=True)
def run_in_a_temporary_folder(tmp_path_factory, monkeypatch):
    """Reports that a test saves under their default names stay out of the checkout."""
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))
