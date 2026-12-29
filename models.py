class PasswordEntry:
    def __init__(self, source, username, password, entry_id=None, created_at=None):
        self.id = entry_id
        self.source = source
        self.username = username
        self.password = password
        self.created_at = created_at

    @property
    def source(self):
        return self._source

    @source.setter
    def source(self, value):
        if not value or not value.strip():
            raise ValueError("Source cannot be empty.")
        self._source = value.strip()

    @property
    def username(self):
        return self._username

    @username.setter
    def username(self, value):
        if not value or not value.strip():
            raise ValueError("Username cannot be empty.")
        self._username = value.strip()

    @property
    def password(self):
        return self._password

    @password.setter
    def password(self, value):
        if not value:
            raise ValueError("Password cannot be empty.")
        self._password = value

    @classmethod
    def from_row(cls, row):
        return cls(
            entry_id=row["id"],
            source=row["source"],
            username=row["username"],
            password=row["password"],
            created_at=row["created_at"],
        )

    def __str__(self):
        return f"PasswordEntry(id={self.id}, source={self.source}, username={self.username})"


class MasterConfig:
    def __init__(self, salt, password_hash, config_id=1):
        self.id = config_id
        self.salt = salt
        self.password_hash = password_hash

    @property
    def salt(self):
        return self._salt

    @salt.setter
    def salt(self, value):
        if not isinstance(value, (bytes, bytearray)) or len(value) == 0:
            raise ValueError("Salt must be non-empty bytes.")
        self._salt = bytes(value)

    @property
    def password_hash(self):
        return self._password_hash

    @password_hash.setter
    def password_hash(self, value):
        if not isinstance(value, (bytes, bytearray)) or len(value) == 0:
            raise ValueError("Password hash must be non-empty bytes.")
        self._password_hash = bytes(value)

    @classmethod
    def from_row(cls, row):
        return cls(
            config_id=row["id"],
            salt=row["salt"],
            password_hash=row["password_hash"],
        )

    def __repr__(self):
        return f"MasterConfig(id={self.id}, salt_len={len(self.salt)})"
