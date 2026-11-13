"""GitHub App installation lifecycle and repository listing.

No live GitHub account and no database: the App HTTP layer is replaced by a
fake and the repository by an in-memory stub. These tests prove authorization,
workspace scoping and refusal paths, not that an installation exists.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import HTTPException

from app.integrations import github as gh
from app.security import Principal
from app.service import ScanService

USER = Principal(id="user-1", email="a@example.com", token="token")


class FakeRepo:
    def __init__(self, installations: list[dict[str, Any]] | None = None) -> None:
        self.installations = installations or []
        self.saved: list[dict[str, Any]] = []
        self.revoked: list[tuple[str, int]] = []
        self.audits: list[dict[str, Any]] = []

    async def list_github_installations(self, workspace_id: str):
        return [row for row in self.installations if row["workspace_id"] == workspace_id]

    async def save_github_installation(self, values):
        self.saved.append(values)
        return {**values, "created_at": "2026-11-13T00:00:00Z"}

    async def revoke_github_installation(self, workspace_id: str, installation_id: int):
        self.revoked.append((workspace_id, installation_id))

    async def audit(self, values):
        self.audits.append(values)


class FakeApp:
    configured = True

    def __init__(
        self,
        installation: dict[str, Any] | None = None,
        repositories: dict[int, list[dict[str, Any]]] | None = None,
        installation_lookup: int = 11,
        branches: list[dict[str, Any]] | None = None,
        commits: list[dict[str, Any]] | None = None,
        fail: Exception | None = None,
        fail_for: set[int] | None = None,
    ) -> None:
        self.installation = installation or {
            "id": 11,
            "account": {"login": "acme"},
            "repository_selection": "selected",
            "permissions": {"contents": "read"},
        }
        self.repositories = repositories or {}
        self.installation_lookup = installation_lookup
        self.branches = branches or []
        self.commits = commits or []
        self.fail = fail
        self.fail_for = fail_for or set()
        self.commit_calls: list[tuple[str, str, str | None]] = []

    async def get_installation(self, installation_id: int):
        if self.fail:
            raise self.fail
        return {**self.installation, "id": installation_id}

    async def list_repositories(self, installation_id: int):
        if installation_id in self.fail_for:
            raise gh.GitHubError("installation token refused", 502)
        return self.repositories.get(installation_id, [])

    async def installation_for(self, owner: str, repo: str) -> int:
        return self.installation_lookup

    async def list_branches(self, owner: str, repo: str):
        return self.branches

    async def list_commits(self, owner: str, repo: str, ref: str | None = None):
        self.commit_calls.append((owner, repo, ref))
        return self.commits


class StubService(ScanService):
    def __init__(self, repo: FakeRepo, role: str | None) -> None:
        super().__init__(repo=repo)  # type: ignore[arg-type]
        self._stub_role = role

    async def _role(self, principal: Principal, workspace_id: str) -> str | None:
        return self._stub_role


def use_app(monkeypatch, app: FakeApp | gh.GitHubApp) -> None:
    monkeypatch.setattr(gh.GitHubApp, "from_settings", lambda: app)


@pytest.mark.asyncio
async def test_repository_listing_refuses_without_app(monkeypatch):
    service = StubService(FakeRepo(), role="admin")
    monkeypatch.setattr(
        gh.GitHubApp, "from_settings", lambda: gh.GitHubApp(app_id="", private_key="")
    )

    with pytest.raises(HTTPException) as exc:
        await service.list_github_repositories(USER, workspace_id="w1")
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_only_owner_or_admin_can_connect(monkeypatch):
    app = FakeApp()
    use_app(monkeypatch, app)
    repo = FakeRepo()
    service = StubService(repo, role="analyst")

    with pytest.raises(HTTPException) as exc:
        await service.connect_github_installation(
            USER, workspace_id="w1", installation_id=11
        )
    assert exc.value.status_code == 403
    assert repo.saved == []


@pytest.mark.asyncio
async def test_connect_stores_verified_installation(monkeypatch):
    app = FakeApp()
    use_app(monkeypatch, app)
    repo = FakeRepo()
    service = StubService(repo, role="admin")

    saved = await service.connect_github_installation(
        USER, workspace_id="w1", installation_id=11
    )

    assert saved["installation_id"] == 11
    assert repo.saved[0]["workspace_id"] == "w1"
    assert repo.saved[0]["account_login"] == "acme"
    assert repo.saved[0]["repository_selection"] == "selected"
    assert repo.audits[0]["action"] == "github.installation.connected"


@pytest.mark.asyncio
async def test_connect_rejects_unknown_installation(monkeypatch):
    use_app(monkeypatch, FakeApp(fail=gh.GitHubError("not found", 404)))
    repo = FakeRepo()
    service = StubService(repo, role="owner")

    with pytest.raises(HTTPException) as exc:
        await service.connect_github_installation(
            USER, workspace_id="w1", installation_id=999
        )
    assert exc.value.status_code == 404
    assert repo.saved == []


@pytest.mark.asyncio
async def test_repositories_are_scoped_to_workspace_installations(monkeypatch):
    app = FakeApp(
        repositories={
            11: [
                {
                    "name": "widgets",
                    "full_name": "acme/widgets",
                    "private": True,
                    "default_branch": "main",
                    "owner": {"login": "acme"},
                }
            ]
        }
    )
    use_app(monkeypatch, app)
    repo = FakeRepo(
        installations=[
            {
                "workspace_id": "w1",
                "installation_id": 11,
                "account_login": "acme",
                "repository_selection": "selected",
            }
        ]
    )
    service = StubService(repo, role="viewer")

    result = await service.list_github_repositories(USER, workspace_id="w1")

    assert result["configured"] is True
    assert [row["installation_id"] for row in result["repositories"]] == [11]
    assert result["repositories"][0]["full_name"] == "acme/widgets"
    assert result["problems"] == []


@pytest.mark.asyncio
async def test_one_bad_installation_does_not_blank_the_list(monkeypatch):
    app = FakeApp(
        repositories={12: [{"name": "ok", "full_name": "acme/ok", "owner": {"login": "acme"}}]},
        fail_for={11},
    )
    use_app(monkeypatch, app)
    repo = FakeRepo(
        installations=[
            {"workspace_id": "w1", "installation_id": 11, "account_login": "old"},
            {"workspace_id": "w1", "installation_id": 12, "account_login": "acme"},
        ]
    )
    service = StubService(repo, role="viewer")

    result = await service.list_github_repositories(USER, workspace_id="w1")

    assert [row["full_name"] for row in result["repositories"]] == ["acme/ok"]
    assert result["problems"][0]["installation_id"] == 11


@pytest.mark.asyncio
async def test_branches_reject_repo_from_unconnected_installation(monkeypatch):
    app = FakeApp(installation_lookup=99)
    use_app(monkeypatch, app)
    repo = FakeRepo(
        installations=[{"workspace_id": "w1", "installation_id": 11, "account_login": "acme"}]
    )
    service = StubService(repo, role="developer")

    with pytest.raises(HTTPException) as exc:
        await service.list_github_branches(
            USER, workspace_id="w1", owner="someone", repo="else"
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_branches_and_commits_are_returned_for_connected_repo(monkeypatch):
    app = FakeApp(
        installation_lookup=11,
        branches=[{"name": "main", "sha": "abc123", "protected": True}],
        commits=[{"sha": "abc123", "message": "init", "author": "A", "date": "2026-11-01"}],
    )
    use_app(monkeypatch, app)
    repo = FakeRepo(
        installations=[{"workspace_id": "w1", "installation_id": 11, "account_login": "acme"}]
    )
    service = StubService(repo, role="analyst")

    branches = await service.list_github_branches(
        USER, workspace_id="w1", owner="acme", repo="widgets"
    )
    commits = await service.list_github_commits(
        USER, workspace_id="w1", owner="acme", repo="widgets", ref="main"
    )

    assert branches["branches"][0]["name"] == "main"
    assert commits["commits"][0]["sha"] == "abc123"
    assert app.commit_calls == [("acme", "widgets", "main")]


@pytest.mark.asyncio
async def test_commits_without_ref_still_work(monkeypatch):
    app = FakeApp(installation_lookup=11, commits=[])
    use_app(monkeypatch, app)
    repo = FakeRepo(
        installations=[{"workspace_id": "w1", "installation_id": 11, "account_login": "acme"}]
    )
    service = StubService(repo, role="viewer")

    await service.list_github_commits(USER, workspace_id="w1", owner="acme", repo="widgets")
    assert app.commit_calls == [("acme", "widgets", None)]


@pytest.mark.asyncio
async def test_disconnect_requires_admin_and_audits(monkeypatch):
    use_app(monkeypatch, FakeApp())
    repo = FakeRepo()

    with pytest.raises(HTTPException) as exc:
        await StubService(repo, role="developer").disconnect_github_installation(
            USER, workspace_id="w1", installation_id=11
        )
    assert exc.value.status_code == 403
    assert repo.revoked == []

    result = await StubService(repo, role="admin").disconnect_github_installation(
        USER, workspace_id="w1", installation_id=11
    )
    assert result["revoked"] is True
    assert repo.revoked == [("w1", 11)]
    assert repo.audits[0]["action"] == "github.installation.disconnected"


@pytest.mark.asyncio
async def test_non_member_cannot_list_installations(monkeypatch):
    use_app(monkeypatch, FakeApp())
    service = StubService(FakeRepo(), role=None)

    with pytest.raises(HTTPException) as exc:
        await service.list_github_installations(USER, workspace_id="w1")
    assert exc.value.status_code == 404
