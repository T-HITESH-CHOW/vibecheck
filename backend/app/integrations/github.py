"""GitHub App client.

Read-only by design: the app requests repository contents and nothing else, and
the credentials live in the environment, never in the database or the browser.
Every method here is a thin, explicit HTTP call so tests can use a fake
transport instead of a live GitHub account.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

import httpx
import jwt

from app.config import settings

API_BASE = "https://api.github.com"
USER_AGENT = "VibeCheck/1.0 (+https://vibecheck.dev)"


class GitHubError(Exception):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _private_key(raw: str) -> str:
    return raw.replace("\\n", "\n").strip()


def verify_webhook_signature(secret: str, body: bytes, signature: str | None) -> bool:
    """Constant-time check of X-Hub-Signature-256."""
    if not secret or not signature or not signature.startswith("sha256="):
        return False
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={digest}", signature)


@dataclass
class GitHubApp:
    app_id: str = ""
    slug: str = ""
    private_key: str = ""
    api_base: str = API_BASE

    @classmethod
    def from_settings(cls) -> "GitHubApp":
        return cls(
            app_id=settings.github_app_id,
            slug=settings.github_app_slug,
            private_key=settings.github_private_key,
            api_base=API_BASE,
        )

    @property
    def configured(self) -> bool:
        return bool(self.app_id and self.private_key)

    def app_jwt(self, now: int | None = None) -> str:
        """Short-lived RS256 token identifying the app itself (max 10 minutes)."""
        if not self.configured:
            raise GitHubError("The GitHub App is not configured on this deployment.", 503)
        issued = int(now if now is not None else time.time())
        payload = {"iat": issued - 60, "exp": issued + 540, "iss": self.app_id}
        try:
            return jwt.encode(payload, _private_key(self.private_key), algorithm="RS256")
        except Exception as exc:  # noqa: BLE001 - key format errors must be explicit
            raise GitHubError(
                "GITHUB_PRIVATE_KEY is not a usable RSA private key.", 503
            ) from exc

    def _headers(self, token: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT,
        }

    async def installation_for(self, owner: str, repo: str) -> int:
        """Installation id that can read this repository."""
        url = f"{self.api_base}/repos/{owner}/{repo}/installation"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(url, headers=self._headers(self.app_jwt()))
        if response.status_code == 404:
            raise GitHubError(
                "The GitHub App is not installed on that repository.", 404
            )
        if response.status_code != 200:
            raise GitHubError(
                f"GitHub refused the installation lookup ({response.status_code}).", 502
            )
        return int(response.json()["id"])

    async def installation_token(self, installation_id: int) -> str:
        url = f"{self.api_base}/app/installations/{installation_id}/access_tokens"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(url, headers=self._headers(self.app_jwt()))
        if response.status_code not in (200, 201):
            raise GitHubError(
                f"GitHub refused an installation token ({response.status_code}).", 502
            )
        return str(response.json()["token"])

    async def get_installation(self, installation_id: int) -> dict:
        """Metadata for one installation, used to verify a claimed id."""
        url = f"{self.api_base}/app/installations/{installation_id}"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(url, headers=self._headers(self.app_jwt()))
        if response.status_code == 404:
            raise GitHubError(
                "GitHub does not know that installation for this App.", 404
            )
        if response.status_code != 200:
            raise GitHubError(
                f"GitHub refused the installation lookup ({response.status_code}).", 502
            )
        return dict(response.json() or {})

    async def list_branches(
        self, owner: str, repo: str, *, per_page: int = 100
    ) -> list[dict]:
        """Branch names and head SHAs for a repository the App can read."""
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        url = f"{self.api_base}/repos/{owner}/{repo}/branches"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                url, headers=self._headers(token), params={"per_page": per_page}
            )
        if response.status_code == 404:
            raise GitHubError("That repository was not found.", 404)
        if response.status_code != 200:
            raise GitHubError(
                f"GitHub refused the branch list ({response.status_code}).", 502
            )
        branches = []
        for row in response.json() or []:
            branches.append(
                {
                    "name": str(row.get("name") or ""),
                    "sha": str((row.get("commit") or {}).get("sha") or ""),
                    "protected": bool(row.get("protected")),
                }
            )
        return branches

    async def list_commits(
        self, owner: str, repo: str, ref: str | None = None, *, per_page: int = 20
    ) -> list[dict]:
        """Recent commits, optionally for one branch or tag."""
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        params: dict[str, str | int] = {"per_page": per_page}
        if ref:
            params["sha"] = ref
        url = f"{self.api_base}/repos/{owner}/{repo}/commits"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(url, headers=self._headers(token), params=params)
        if response.status_code == 404:
            raise GitHubError("That repository or ref was not found.", 404)
        if response.status_code != 200:
            raise GitHubError(
                f"GitHub refused the commit list ({response.status_code}).", 502
            )
        commits = []
        for row in response.json() or []:
            commit = row.get("commit") or {}
            author = commit.get("author") or {}
            commits.append(
                {
                    "sha": str(row.get("sha") or ""),
                    "message": str(commit.get("message") or "").split("\n")[0][:200],
                    "author": str(author.get("name") or ""),
                    "date": str(author.get("date") or ""),
                }
            )
        return commits

    async def get_file(self, owner: str, repo: str, path: str, ref: str) -> dict:
        """One file at an exact ref. Returns decoded content plus its blob sha."""
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        url = f"{self.api_base}/repos/{owner}/{repo}/contents/{path}"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                url, headers=self._headers(token), params={"ref": ref}
            )
        if response.status_code == 404:
            raise GitHubError(f"{path} was not found at that revision.", 404)
        if response.status_code != 200:
            raise GitHubError(
                f"GitHub refused the file read ({response.status_code}).", 502
            )
        body = response.json() or {}
        if body.get("type") != "file" or not body.get("content"):
            raise GitHubError(f"{path} is not a file with readable content.", 422)
        import base64

        try:
            decoded = base64.b64decode(body["content"]).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise GitHubError(f"{path} is not valid UTF-8 text.", 422) from exc
        return {"content": decoded, "sha": body.get("sha"), "size": body.get("size")}

    async def _write(self, method: str, url: str, token: str, **kwargs) -> dict:
        """Write call with GitHub's failure modes mapped to explicit errors."""
        async with httpx.AsyncClient(timeout=45) as client:
            response = await client.request(method, url, headers=self._headers(token), **kwargs)
        if response.status_code == 403:
            raise GitHubError(
                "GitHub refused the request. The App installation is missing repository "
                "contents or pull request write permission.",
                403,
            )
        if response.status_code == 404:
            raise GitHubError("The repository or ref was not found for this installation.", 404)
        if response.status_code == 409:
            raise GitHubError("GitHub reported a conflicting modification.", 409)
        if response.status_code == 429:
            raise GitHubError("GitHub rate limited the request; retry later.", 429)
        if response.status_code == 422:
            detail = ""
            try:
                detail = str((response.json() or {}).get("message") or "")
            except ValueError:
                detail = ""
            raise GitHubError(f"GitHub rejected the request: {detail or 'unprocessable'}", 422)
        if response.status_code not in (200, 201):
            raise GitHubError(
                f"GitHub refused the write ({response.status_code}).", 502
            )
        try:
            return dict(response.json() or {})
        except ValueError as exc:
            raise GitHubError("GitHub returned a non-JSON write response.", 502) from exc

    async def get_repository(self, owner: str, repo: str) -> dict:
        """Repository metadata, including its default branch."""
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                f"{self.api_base}/repos/{owner}/{repo}", headers=self._headers(token)
            )
        if response.status_code == 404:
            raise GitHubError("That repository was not found.", 404)
        if response.status_code != 200:
            raise GitHubError(f"GitHub refused the repository read ({response.status_code}).", 502)
        body = response.json() or {}
        return {
            "default_branch": body.get("default_branch"),
            "private": bool(body.get("private")),
            "full_name": body.get("full_name"),
        }

    async def update_ref(self, owner: str, repo: str, branch: str, sha: str) -> dict:
        """Point an existing branch at a new commit (used only on the branch just created)."""
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        return await self._write(
            "PATCH",
            f"{self.api_base}/repos/{owner}/{repo}/git/refs/heads/{branch}",
            token,
            json={"sha": sha, "force": False},
        )

    async def create_ref(self, owner: str, repo: str, branch: str, sha: str) -> dict:
        """Create a new branch pointing at the pinned commit. Never force-updates."""
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        return await self._write(
            "POST",
            f"{self.api_base}/repos/{owner}/{repo}/git/refs",
            token,
            json={"ref": f"refs/heads/{branch}", "sha": sha},
        )

    async def create_blob(self, owner: str, repo: str, content: str) -> dict:
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        return await self._write(
            "POST",
            f"{self.api_base}/repos/{owner}/{repo}/git/blobs",
            token,
            json={"content": content, "encoding": "utf-8"},
        )

    async def create_tree(
        self, owner: str, repo: str, entries: list[dict], base_tree: str | None = None
    ) -> dict:
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        payload: dict = {"tree": entries}
        if base_tree:
            payload["base_tree"] = base_tree
        return await self._write(
            "POST", f"{self.api_base}/repos/{owner}/{repo}/git/trees", token, json=payload
        )

    async def create_commit(
        self, owner: str, repo: str, message: str, tree: str, parents: list[str]
    ) -> dict:
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        return await self._write(
            "POST",
            f"{self.api_base}/repos/{owner}/{repo}/git/commits",
            token,
            json={"message": message, "tree": tree, "parents": parents},
        )

    async def get_commit(self, owner: str, repo: str, sha: str) -> dict:
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                f"{self.api_base}/repos/{owner}/{repo}/commits/{sha}",
                headers=self._headers(token),
            )
        if response.status_code == 404:
            raise GitHubError("That commit was not found.", 404)
        if response.status_code != 200:
            raise GitHubError(f"GitHub refused the commit read ({response.status_code}).", 502)
        return dict(response.json() or {})

    async def create_pull_request(
        self, owner: str, repo: str, *, head: str, base: str, title: str, body: str
    ) -> dict:
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        return await self._write(
            "POST",
            f"{self.api_base}/repos/{owner}/{repo}/pulls",
            token,
            json={"head": head, "base": base, "title": title, "body": body},
        )

    async def get_pull_request(self, owner: str, repo: str, number: int) -> dict:
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        return await self._write(
            "GET", f"{self.api_base}/repos/{owner}/{repo}/pulls/{number}", token
        )

    async def list_repositories(self, installation_id: int) -> list[dict]:
        token = await self.installation_token(installation_id)
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                f"{self.api_base}/installation/repositories",
                headers=self._headers(token),
                params={"per_page": 100},
            )
        if response.status_code != 200:
            raise GitHubError(
                f"GitHub refused the repository list ({response.status_code}).", 502
            )
        return list((response.json() or {}).get("repositories", []))

    async def download_zipball(
        self, owner: str, repo: str, ref: str | None = None, max_bytes: int | None = None
    ) -> bytes:
        """Read-only archive download; refuses anything above the upload limit."""
        installation_id = await self.installation_for(owner, repo)
        token = await self.installation_token(installation_id)
        limit = max_bytes or settings.max_zip_bytes
        suffix = f"/{ref}" if ref else ""
        url = f"{self.api_base}/repos/{owner}/{repo}/zipball{suffix}"

        async with httpx.AsyncClient(timeout=120, follow_redirects=True) as client:
            async with client.stream("GET", url, headers=self._headers(token)) as response:
                if response.status_code != 200:
                    raise GitHubError(
                        f"GitHub refused the archive download ({response.status_code}).",
                        404 if response.status_code == 404 else 502,
                    )
                buffer = bytearray()
                async for chunk in response.aiter_bytes():
                    buffer.extend(chunk)
                    if len(buffer) > limit:
                        raise GitHubError(
                            f"Repository archive exceeds the {limit} byte limit.", 413
                        )
        if not buffer:
            raise GitHubError("GitHub returned an empty archive.", 502)
        return bytes(buffer)


__all__ = ["GitHubApp", "GitHubError", "verify_webhook_signature"]
