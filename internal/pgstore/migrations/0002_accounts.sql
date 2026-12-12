-- People are of the login provider; only who belongs where is kept here.
CREATE TABLE members (
    company_id text        NOT NULL REFERENCES companies (id),
    uid        text        NOT NULL,
    email      text        NOT NULL,
    role       text        NOT NULL CHECK (role IN ('owner', 'member')),
    joined_at  timestamptz NOT NULL,
    PRIMARY KEY (company_id, uid)
);

CREATE INDEX members_by_uid ON members (uid, company_id);

CREATE TABLE invitations (
    token_hash bytea       PRIMARY KEY,
    company_id text        NOT NULL REFERENCES companies (id),
    email      text        NOT NULL,
    role       text        NOT NULL CHECK (role IN ('owner', 'member')),
    expires_at timestamptz NOT NULL,
    invited_by text        NOT NULL
);
