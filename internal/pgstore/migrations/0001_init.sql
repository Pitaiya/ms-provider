CREATE TABLE companies (
    id         text        PRIMARY KEY,
    name       text        NOT NULL,
    active     boolean     NOT NULL,
    created_at timestamptz NOT NULL
);

-- Only hashes of tokens and API keys are kept.
CREATE TABLE enrollments (
    token_hash bytea       PRIMARY KEY,
    company_id text        NOT NULL REFERENCES companies (id),
    project    text        NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE TABLE installations (
    id           text        PRIMARY KEY,
    company_id   text        NOT NULL REFERENCES companies (id),
    project      text        NOT NULL,
    api_key_hash bytea       NOT NULL,
    revoked      boolean     NOT NULL,
    created_at   timestamptz NOT NULL
);

CREATE INDEX installations_by_company ON installations (company_id, created_at, id);
