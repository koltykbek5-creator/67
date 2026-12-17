create table if not exists users (
  id text primary key,
  login text unique not null,
  name text not null,
  avatar text default '',
  role text not null default 'user',
  banned boolean not null default false,
  salt text not null,
  password_hash text not null,
  created_at timestamptz not null default now()
);

create table if not exists sessions (
  token text primary key,
  user_id text not null references users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists messages (
  id text primary key,
  sender_id text not null,
  sender text not null,
  recipient_id text not null,
  text text not null,
  created_at timestamptz not null default now(),
  read_at timestamptz
);

create table if not exists general_messages (
  id text primary key,
  sender_id text not null,
  sender text not null,
  text text not null,
  created_at timestamptz not null default now()
);

create table if not exists communities (
  id text primary key,
  name text not null,
  description text not null,
  owner jsonb not null,
  members jsonb not null default '[]'::jsonb,
  posts jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists stories (
  id text primary key,
  author_id text not null,
  author text not null,
  avatar text default '',
  src text not null,
  media_type text not null,
  caption text default '',
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create table if not exists reels (
  id text primary key,
  src text not null,
  title text not null,
  author text not null,
  created_at timestamptz not null default now()
);

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'media',
  'media',
  true,
  52428800,
  array[
    'image/jpeg', 'image/png', 'image/webp', 'image/gif',
    'video/mp4', 'video/webm', 'video/quicktime', 'video/x-m4v', 'application/octet-stream'
  ]
)
on conflict (id) do update
set public = true,
    file_size_limit = 52428800,
    allowed_mime_types = array[
      'image/jpeg', 'image/png', 'image/webp', 'image/gif',
      'video/mp4', 'video/webm', 'video/quicktime', 'video/x-m4v', 'application/octet-stream'
    ];

alter table users enable row level security;
alter table sessions enable row level security;
alter table messages enable row level security;
alter table general_messages enable row level security;
alter table communities enable row level security;
alter table stories enable row level security;
alter table reels enable row level security;
