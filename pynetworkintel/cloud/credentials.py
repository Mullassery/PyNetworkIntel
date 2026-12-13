"""Cloud platform credential management.

Profiles are stored as JSON under ``~/.pynetworkintel/cloud`` (one file per
provider). Files are written atomically with mode 0600 from the moment they
exist, inside a 0700 directory. Previously the file was written with the
process umask (typically 0644) and only chmod'ed afterwards, the directory
was left at 0755, and a corrupt file was silently replaced, which dropped
every other stored profile.
"""

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_PROVIDERS = ("aws", "azure", "gcp")


class CredentialStoreError(RuntimeError):
    """A credential file exists but cannot be read safely."""


class CloudCredentialManager:
    """Manage credentials for cloud platforms (AWS, Azure, GCP)."""

    def __init__(self, config_dir: str | None = None):
        """
        Initialize credential manager.

        Args:
            config_dir: Directory to store credentials (default: ~/.pynetworkintel/cloud)
        """
        self.config_dir = Path(config_dir or Path.home() / ".pynetworkintel" / "cloud")
        self.config_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.config_dir, 0o700)
        except OSError as e:  # pragma: no cover - e.g. a directory owned by someone else
            logger.warning(f"Could not restrict {self.config_dir} to 0700: {e}")
        self.credentials: dict[str, Any] = {}

    # -- storage helpers ----------------------------------------------

    def _path(self, provider: str) -> Path:
        if provider not in _PROVIDERS:
            raise ValueError(f"Unknown provider {provider!r}")
        return self.config_dir / f"{provider}.json"

    def _read(self, provider: str) -> dict[str, Any]:
        """All profiles for ``provider``; ``{}`` if the file does not exist.

        Raises ``CredentialStoreError`` for unreadable/corrupt files instead
        of treating them as empty (which made the next store wipe them).
        """
        path = self._path(provider)
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError) as e:
            raise CredentialStoreError(f"Cannot read {path}: {e}") from e
        if not isinstance(data, dict):
            raise CredentialStoreError(f"{path} does not contain a JSON object")
        return data

    def _write(self, provider: str, data: dict[str, Any]) -> None:
        """Atomically replace the provider file; it is 0600 from creation."""
        path = self._path(provider)
        fd, tmp = tempfile.mkstemp(prefix=f".{provider}.", suffix=".tmp", dir=self.config_dir)
        try:
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def _store(self, provider: str, profile_name: str, entry: dict[str, Any]) -> None:
        data = self._read(provider)
        data[profile_name] = entry
        self._write(provider, data)
        logger.info(f"Stored {provider.upper()} credentials for profile: {profile_name}")

    def _load(self, provider: str, profile_name: str) -> dict[str, Any] | None:
        if not self._path(provider).exists():
            logger.warning(
                f"{provider.upper()} credentials file not found at {self._path(provider)}"
            )
            return None
        try:
            return self._read(provider).get(profile_name)
        except CredentialStoreError as e:
            logger.error(f"Failed to load {provider.upper()} credentials: {e}")
            return None

    def _profiles(self, provider: str) -> list[str]:
        try:
            return list(self._read(provider))
        except CredentialStoreError as e:
            logger.error(str(e))
            return []

    def _delete(self, provider: str, profile_name: str) -> None:
        try:
            data = self._read(provider)
        except CredentialStoreError as e:
            logger.error(f"Failed to delete {provider.upper()} profile: {e}")
            return
        if profile_name in data:
            del data[profile_name]
            self._write(provider, data)
            logger.info(f"Deleted {provider.upper()} profile: {profile_name}")

    # -- public API ---------------------------------------------------

    def store_aws_credentials(
        self,
        profile_name: str,
        access_key_id: str,
        secret_access_key: str,
        regions: list | None = None,
    ):
        """Store AWS credentials."""
        self._store(
            "aws",
            profile_name,
            {
                "access_key_id": access_key_id,
                "secret_access_key": secret_access_key,
                "regions": regions or [],
            },
        )

    def store_azure_credentials(
        self,
        profile_name: str,
        subscription_id: str,
        client_id: str,
        client_secret: str,
        tenant_id: str,
    ):
        """Store Azure credentials."""
        self._store(
            "azure",
            profile_name,
            {
                "subscription_id": subscription_id,
                "client_id": client_id,
                "client_secret": client_secret,
                "tenant_id": tenant_id,
            },
        )

    def store_gcp_credentials(self, profile_name: str, project_id: str, credentials_path: str):
        """Store GCP credentials reference."""
        self._store(
            "gcp",
            profile_name,
            {"project_id": project_id, "credentials_path": credentials_path},
        )

    def load_aws_credentials(self, profile_name: str) -> dict[str, Any] | None:
        """Load AWS credentials."""
        return self._load("aws", profile_name)

    def load_azure_credentials(self, profile_name: str) -> dict[str, Any] | None:
        """Load Azure credentials."""
        return self._load("azure", profile_name)

    def load_gcp_credentials(self, profile_name: str) -> dict[str, Any] | None:
        """Load GCP credentials."""
        return self._load("gcp", profile_name)

    def get_aws_profiles(self) -> list:
        """Get list of stored AWS profiles."""
        return self._profiles("aws")

    def get_azure_profiles(self) -> list:
        """Get list of stored Azure profiles."""
        return self._profiles("azure")

    def get_gcp_profiles(self) -> list:
        """Get list of stored GCP profiles."""
        return self._profiles("gcp")

    def delete_aws_profile(self, profile_name: str):
        """Delete AWS profile."""
        self._delete("aws", profile_name)

    def delete_azure_profile(self, profile_name: str):
        """Delete Azure profile."""
        self._delete("azure", profile_name)

    def delete_gcp_profile(self, profile_name: str):
        """Delete GCP profile."""
        self._delete("gcp", profile_name)
