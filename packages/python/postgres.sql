-- 4D Auth tables (Postgres / Supabase). Same tables as the Laravel migration and the Python package.
-- Times are Unix milliseconds. Byte values are base64url text.

create table if not exists fourd_reg_challenges (
  user_id    text primary key,
  challenge  text   not null,
  expires_at bigint not null
);

create table if not exists fourd_credentials (
  id          text primary key,
  user_id     text    not null,
  public_key  text    not null,
  alg         integer not null,
  sign_count  bigint  not null default 0,
  transports  text    not null default '[]',
  created_at  bigint  not null
);
create index if not exists fourd_credentials_user_id on fourd_credentials (user_id);

create table if not exists fourd_secrets (
  user_id      text primary key,
  hash         text    not null,
  fails        integer not null default 0,
  locked_until bigint
);

create table if not exists fourd_transactions (
  id                 text primary key,
  user_id            text   not null,
  payee              text   not null,
  amount             bigint not null,
  currency           char(3) not null,
  nonce              text   not null,
  issued_at          bigint not null,
  expires_at         bigint not null,
  status             text   not null default 'pending',
  credential_id      text,
  client_data_json   text,
  authenticator_data text,
  signature          text,
  approval_hash      text,
  approved_at        bigint
);
create index if not exists fourd_transactions_user_id on fourd_transactions (user_id);

create table if not exists fourd_ledger (
  idx           bigint primary key,
  prev_hash     char(64) not null,
  approval_hash char(64) not null,
  tx_id         text     not null unique,
  created_at    bigint   not null,
  hash          char(64) not null unique
);

-- Supabase: these tables are for your server only. Turning on row level security with
-- no policies blocks the public anon key; your server connects with the database URL
-- or the service role, which bypass RLS.
alter table fourd_reg_challenges enable row level security;
alter table fourd_credentials    enable row level security;
alter table fourd_secrets        enable row level security;
alter table fourd_transactions   enable row level security;
alter table fourd_ledger         enable row level security;
