"""CORS allow-list.

The backend is called directly from the browser, so the origin list is the
boundary. It must accept exactly the configured frontends — no wildcard — and
it must accept more than one of them because preview deployments exist.
"""

from __future__ import annotations

from app.api import app
from app.config import Settings


def test_single_origin() -> None:
    settings = Settings(frontend_url="https://vibecheck-kange1.vercel.app")
    assert settings.frontend_origins == ("https://vibecheck-kange1.vercel.app",)


def test_comma_separated_origins_are_all_kept() -> None:
    settings = Settings(
        frontend_url=(
            "https://vibecheck-kange1.vercel.app, "
            "https://vibecheck-p18nxnjiu-kange1.vercel.app ,"
            "http://localhost:3001"
        )
    )
    assert settings.frontend_origins == (
        "https://vibecheck-kange1.vercel.app",
        "https://vibecheck-p18nxnjiu-kange1.vercel.app",
        "http://localhost:3001",
    )


def test_duplicates_and_trailing_slashes_are_normalised() -> None:
    settings = Settings(
        frontend_url="https://a.example/ , https://a.example, https://b.example/"
    )
    assert settings.frontend_origins == ("https://a.example", "https://b.example")


def test_non_http_entries_are_dropped_not_widened() -> None:
    settings = Settings(frontend_url="*, null, https://ok.example, file:///tmp/x")
    assert settings.frontend_origins == ("https://ok.example",)


def test_empty_configuration_allows_nothing() -> None:
    assert Settings(frontend_url="").frontend_origins == ()


def test_app_registers_the_parsed_origins() -> None:
    from app.config import settings

    cors = [
        middleware
        for middleware in app.user_middleware
        if middleware.cls.__name__ == "CORSMiddleware"
    ]
    assert cors, "CORSMiddleware must be installed"
    assert cors[0].kwargs["allow_origins"] == list(settings.frontend_origins)
    assert "*" not in cors[0].kwargs["allow_origins"]
    # Authentication is a bearer header, not a cookie, so credentials stay off
    # and the allow-list stays explicit.
    assert cors[0].kwargs["allow_credentials"] is False
    assert "Authorization" in cors[0].kwargs["allow_headers"]
