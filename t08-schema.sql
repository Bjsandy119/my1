-- T08 전용 테이블. 기존 T07 테이블은 건드리지 않는다. 서버(service role)만 접근하며 RLS로 anon/authenticated 접근을 모두 막는다.
create table if not exists t08_users (id uuid primary key, username text unique not null, created_at timestamptz not null default now());
create table if not exists t08_credentials (id text primary key, user_id uuid not null references t08_users(id) on delete cascade, public_key text not null, counter bigint not null default 0, transports text[] not null default '{}', name text not null, created_at timestamptz not null default now());
create table if not exists t08_challenges (challenge text primary key, kind text not null check (kind in ('register','login')), user_id uuid, pending_username text, expires_at timestamptz not null);
create table if not exists t08_sessions (token_hash text primary key, user_id uuid not null references t08_users(id) on delete cascade, expires_at timestamptz not null);
create table if not exists t08_notes (id bigserial primary key, user_id uuid not null references t08_users(id) on delete cascade, title text not null, body text not null);
alter table t08_users enable row level security;
alter table t08_credentials enable row level security;
alter table t08_challenges enable row level security;
alter table t08_sessions enable row level security;
alter table t08_notes enable row level security;
