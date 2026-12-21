CREATE TABLE jx_message_template (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event text UNIQUE,
    message_type varchar(40) NOT NULL,
    name varchar(80) NOT NULL UNIQUE,
    title_template text NOT NULL,
    body_template text NOT NULL,
    default_audience text NOT NULL DEFAULT 'selected' CHECK (default_audience IN ('selected','all')),
    default_audience_scope text NOT NULL DEFAULT 'existing' CHECK (default_audience_scope IN ('existing','future')),
    default_ttl_hours integer NOT NULL DEFAULT 0 CHECK (default_ttl_hours >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE jx_message (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    template_id bigint NOT NULL,
    reference text,
    variables jsonb NOT NULL CHECK (jsonb_typeof(variables) = 'object'),
    title varchar(120) NOT NULL,
    body text NOT NULL,
    audience text NOT NULL CHECK (audience IN ('selected', 'all')),
    issuer varchar(255) COLLATE "C" NOT NULL,
    audience_scope text NOT NULL CHECK (audience_scope IN ('existing','future')),
    recipient_count bigint NOT NULL DEFAULT 0 CHECK (recipient_count >= 0),
    publisher_uin bigint NOT NULL,
    operation_key varchar(65) NOT NULL,
    request_hash bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    publish_at timestamptz NOT NULL,
    visible_from timestamptz NOT NULL,
    visible_until timestamptz,
    UNIQUE (publisher_uin, operation_key),
    CHECK (audience = 'all' OR audience_scope = 'existing'),
    CHECK (visible_from >= publish_at AND (visible_until IS NULL OR visible_until > visible_from))
);

CREATE INDEX idx_message_sent ON jx_message (publisher_uin, id DESC);
CREATE INDEX idx_message_broadcast ON jx_message (issuer, visible_from DESC, id DESC)
    INCLUDE (publish_at, visible_until, audience_scope) WHERE audience = 'all';

-- Freeze the visibility window at delivery so inbox and badge queries can
-- filter within one user's index range before fetching any message bodies.
CREATE TABLE jx_message_recipient (
    message_id bigint NOT NULL,
    template_id bigint NOT NULL,
    recipient_uin bigint NOT NULL,
    audience text NOT NULL CHECK (audience IN ('selected','all')),
    visible_from timestamptz NOT NULL,
    visible_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    read_at timestamptz,
    PRIMARY KEY (message_id, recipient_uin),
    CHECK (audience = 'selected' OR read_at IS NOT NULL)
);
COMMENT ON COLUMN jx_message_recipient.read_at IS 'NULL for unread direct messages. Broadcast rows exist only after first read.';
CREATE INDEX idx_message_inbox ON jx_message_recipient (recipient_uin, visible_from DESC, message_id DESC) WHERE audience = 'selected';
CREATE INDEX idx_message_unread ON jx_message_recipient (recipient_uin, visible_from) INCLUDE (visible_until) WHERE audience = 'selected' AND read_at IS NULL;
CREATE INDEX idx_message_broadcast_read ON jx_message_recipient (recipient_uin, message_id) WHERE audience = 'all';
