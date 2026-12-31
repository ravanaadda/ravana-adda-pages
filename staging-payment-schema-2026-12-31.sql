-- RAVANA ADDA STAGING ONLY -- payment verification schema 2026-12-31
-- Run ONLY in the separate FREE Supabase staging project. NEVER in production.
-- No real user/payment/UPI/personal data. Dummy data only.
-- Minimal subset: profiles, posts+blocks (dependencies of likes/blocked),
-- follows, likes, earning_ledger, payout_requests, payout_details,
-- adm()/ok_user()/blocked(), payment RPCs from payment-audit-fix-2026-12-31.sql
-- (rules unchanged: 5,000 real followers + 10,000 real likes + approved,
--  Rs.1,000 = 100000 paise minimum, 3-day UPI-change hold).
-- NOTE: staging profiles.id has NO FK to auth.users so dummy profiles can be
-- seeded in SQL Editor. For Auth-API tests, create dummy auth users and
-- insert/update profiles with id = that auth user's UUID, role as needed.
begin;
create extension if not exists pgcrypto;

create table if not exists public.profiles(
 id uuid primary key default gen_random_uuid(),
 username text unique not null check(username ~ '^[a-zA-Z0-9_.]{3,30}$'),
 display_name text not null default '',
 role text not null default 'user' check(role in('user','admin')),
 is_admin boolean not null default false,
 is_banned boolean not null default false,
 is_private boolean not null default false,
 monetization_status text not null default 'not_eligible'
   check(monetization_status in('not_eligible','under_review','approved','rejected')),
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now());

create table if not exists public.blocks(
 blocker_id uuid not null references public.profiles(id) on delete cascade,
 blocked_id uuid not null references public.profiles(id) on delete cascade,
 created_at timestamptz not null default now(),
 primary key(blocker_id,blocked_id), check(blocker_id<>blocked_id));

create table if not exists public.posts(
 id uuid primary key default gen_random_uuid(),
 author_id uuid not null references public.profiles(id) on delete cascade,
 body text not null default '', status text not null default 'published',
 created_at timestamptz not null default now());

create table if not exists public.follows(
 follower_id uuid not null references public.profiles(id) on delete cascade,
 following_id uuid not null references public.profiles(id) on delete cascade,
 status text not null default 'accepted' check(status in('pending','accepted','rejected')),
 is_flagged_fake boolean not null default false,
 created_at timestamptz not null default now(),
 primary key(follower_id,following_id), check(follower_id<>following_id));

create table if not exists public.likes(
 post_id uuid not null references public.posts(id) on delete cascade,
 user_id uuid not null references public.profiles(id) on delete cascade,
 is_flagged_fake boolean not null default false,
 created_at timestamptz not null default now(),
 primary key(post_id,user_id));

create table if not exists public.earning_ledger(
 id uuid primary key default gen_random_uuid(),
 user_id uuid not null references public.profiles(id) on delete cascade,
 kind text not null check(kind in('monetisation','adjustment')),
 amount_paise bigint not null check(amount_paise<>0),
 status text not null default 'pending' check(status in('pending','credited','paid','rejected')),
 source_ref text, note text,
 created_at timestamptz not null default now(), credited_at timestamptz);
create unique index if not exists ledger_credit_uidx
 on public.earning_ledger(user_id,kind,source_ref) where source_ref is not null;
create index if not exists earning_ledger_user_idx
 on public.earning_ledger(user_id,kind,status);

create table if not exists public.payout_requests(
 id uuid primary key default gen_random_uuid(),
 user_id uuid not null references public.profiles(id) on delete cascade,
 kind text not null default 'monetisation' check(kind in('monetisation')),
 amount_paise bigint not null check(amount_paise>0),
 status text not null default 'pending'
   check(status in('pending','approved','processing','paid','rejected','failed')),
 txn_ref text, utr_ref text,
 upi_id_snapshot text, upi_id_masked text,
 approved_at timestamptz, processing_at timestamptz, paid_at timestamptz,
 decided_at timestamptz, decided_by uuid, failure_reason text,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now());
create unique index if not exists payout_txn_ref_uidx
 on public.payout_requests(txn_ref) where txn_ref is not null;
create unique index if not exists payout_utr_ref_uidx
 on public.payout_requests(utr_ref) where utr_ref is not null;
create unique index if not exists payout_one_open_uidx
 on public.payout_requests(user_id) where status in('pending','approved','processing');

create table if not exists public.payout_details(
 user_id uuid primary key references public.profiles(id) on delete cascade,
 upi_id text, upi_name text, upi_changed_at timestamptz, payment_hold_until timestamptz,
 created_at timestamptz not null default now(), updated_at timestamptz not null default now());

-- Helper functions (same semantics as production)
create or replace function public.adm() returns boolean
language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.profiles
  where id=auth.uid() and (role='admin' or is_admin) and not is_banned) $$;
create or replace function public.ok_user() returns boolean
language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.profiles where id=auth.uid() and not is_banned) $$;
create or replace function public.blocked(a uuid,b uuid) returns boolean
language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.blocks
  where (blocker_id=a and blocked_id=b) or (blocker_id=b and blocked_id=a)) $$;
revoke all on function public.adm(),public.ok_user(),public.blocked(uuid,uuid) from public,anon;
grant execute on function public.adm(),public.ok_user(),public.blocked(uuid,uuid) to authenticated;

-- RLS
alter table public.profiles enable row level security;
alter table public.blocks enable row level security;
alter table public.posts enable row level security;
alter table public.follows enable row level security;
alter table public.likes enable row level security;
alter table public.earning_ledger enable row level security;
alter table public.payout_requests enable row level security;
alter table public.payout_details enable row level security;

revoke all on public.profiles,public.blocks,public.posts,public.follows,public.likes,
 public.earning_ledger,public.payout_requests,public.payout_details from anon;
grant select on public.profiles,public.posts,public.follows,public.likes to authenticated;
grant select,insert,delete on public.blocks to authenticated;
grant select on public.earning_ledger,public.payout_requests,public.payout_details to authenticated;
revoke insert,update,delete on public.earning_ledger,public.payout_requests,public.payout_details
 from authenticated;

drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles for select to authenticated using(true);
drop policy if exists blocks_own on public.blocks;
create policy blocks_own on public.blocks for all to authenticated
 using(blocker_id=auth.uid()) with check(blocker_id=auth.uid());
drop policy if exists posts_read on public.posts;
create policy posts_read on public.posts for select to authenticated using(true);
drop policy if exists follows_read on public.follows;
create policy follows_read on public.follows for select to authenticated using(true);
drop policy if exists likes_read on public.likes;
create policy likes_read on public.likes for select to authenticated using(true);
drop policy if exists ledger_read_own_or_admin on public.earning_ledger;
create policy ledger_read_own_or_admin on public.earning_ledger for select to authenticated
 using(user_id=auth.uid() or public.adm());
drop policy if exists payout_read_own_or_admin on public.payout_requests;
create policy payout_read_own_or_admin on public.payout_requests for select to authenticated
 using(user_id=auth.uid() or public.adm());
drop policy if exists payout_details_read on public.payout_details;
create policy payout_details_read on public.payout_details for select to authenticated
 using(user_id=auth.uid() or public.adm());

-- Payment RPCs: verbatim rules from payment-audit-fix-2026-12-31.sql
create or replace function public.save_payout_details(p_upi text,p_name text)
returns text language plpgsql security definer set search_path=public as $$
declare v_me uuid:=auth.uid(); v_status text; v_disp text; ex record;
begin
 if v_me is null then return 'not_signed_in'; end if;
 if p_upi is null or lower(trim(p_upi)) !~ '^[a-z0-9._-]{2,}@[a-z]{2,}[a-z0-9]*$' then return 'invalid_upi'; end if;
 if p_name is null or length(trim(p_name))<3 then return 'invalid_name'; end if;
 select monetization_status,display_name into v_status,v_disp from public.profiles where id=v_me and not is_banned;
 if v_status<>'approved' then return 'not_approved'; end if;
 if lower(trim(regexp_replace(coalesce(v_disp,''),'[^a-zA-Z ]',' ','g')))<>lower(trim(regexp_replace(p_name,'[^a-zA-Z ]',' ','g'))) then return 'name_mismatch'; end if;
 select * into ex from public.payout_details where user_id=v_me;
 insert into public.payout_details(user_id,upi_id,upi_name,upi_changed_at,payment_hold_until,updated_at)
 values(v_me,lower(trim(p_upi)),trim(p_name),
   case when ex.upi_id is not null and lower(ex.upi_id)<>lower(trim(p_upi)) then now() else ex.upi_changed_at end,
   case when ex.upi_id is not null and lower(ex.upi_id)<>lower(trim(p_upi)) then now()+interval '3 days' else ex.payment_hold_until end,now())
 on conflict(user_id) do update set upi_id=excluded.upi_id,upi_name=excluded.upi_name,
   upi_changed_at=excluded.upi_changed_at,payment_hold_until=excluded.payment_hold_until,updated_at=now();
 return 'saved';
end $$;
revoke all on function public.save_payout_details(text,text) from public,anon;
grant execute on function public.save_payout_details(text,text) to authenticated;

create or replace function public.my_balance_paise() returns bigint
language sql stable security definer set search_path=public as $$
 select coalesce((select sum(amount_paise) from public.earning_ledger where user_id=auth.uid() and kind='monetisation' and status='credited'),0)
      - coalesce((select sum(amount_paise) from public.payout_requests where user_id=auth.uid() and status in('pending','approved','processing','paid')),0)
$$;
revoke all on function public.my_balance_paise() from public,anon;
grant execute on function public.my_balance_paise() to authenticated;

create or replace function public.request_payout() returns text
language plpgsql security definer set search_path=public as $$
declare v_me uuid:=auth.uid(); v_bal bigint; v_f int; v_l int; v_status text; v_upi text; v_hold timestamptz; v_ref text;
begin
 if v_me is null then return 'not_signed_in'; end if;
 perform pg_advisory_xact_lock(hashtext('payout:'||v_me::text));
 if exists(select 1 from public.payout_requests where user_id=v_me and status in('pending','approved','processing')) then return 'already_pending'; end if;
 select monetization_status into v_status from public.profiles where id=v_me and not is_banned;
 select count(*) into v_f from public.follows f join public.profiles fp on fp.id=f.follower_id
  where f.following_id=v_me and not coalesce(f.is_flagged_fake,false) and not coalesce(fp.is_banned,false) and coalesce(f.status,'accepted')='accepted';
 select count(*) into v_l from public.likes l join public.posts p on p.id=l.post_id join public.profiles lp on lp.id=l.user_id
  where p.author_id=v_me and not coalesce(l.is_flagged_fake,false) and not coalesce(lp.is_banned,false);
 if coalesce(v_status,'')<>'approved' or v_f<5000 or v_l<10000 then return 'not_eligible'; end if;
 select upi_id,payment_hold_until into v_upi,v_hold from public.payout_details where user_id=v_me;
 if v_upi is null or trim(v_upi)='' then return 'upi_missing'; end if;
 if v_hold is not null and v_hold>now() then return 'upi_hold'; end if;
 v_bal:=public.my_balance_paise();
 if v_bal<100000 then return 'below_minimum_1000'; end if;
 v_ref:='RA'||to_char(now(),'YYYYMMDD')||upper(substr(replace(gen_random_uuid()::text,'-',''),1,10));
 insert into public.payout_requests(user_id,kind,amount_paise,status,txn_ref,upi_id_snapshot,upi_id_masked)
 values(v_me,'monetisation',v_bal,'pending',v_ref,v_upi,
   left(split_part(v_upi,'@',1),2)||'***@'||split_part(v_upi,'@',2));
 return 'requested:'||v_ref;
exception when unique_violation then return 'already_pending';
end $$;
revoke all on function public.request_payout() from public,anon;
grant execute on function public.request_payout() to authenticated;

create or replace function public.admin_decide_payout(p_id uuid,p_action text,p_ref text default null,p_reason text default null)
returns text language plpgsql security definer set search_path=public as $$
declare r record;
begin
 if not public.adm() then raise exception 'admin only' using errcode='42501'; end if;
 select * into r from public.payout_requests where id=p_id for update;
 if not found then return 'not_found'; end if;
 if p_action='approve' and r.status='pending' then
   update public.payout_requests set status='approved',approved_at=now(),decided_at=now(),decided_by=auth.uid(),updated_at=now() where id=p_id; return 'approved';
 elsif p_action='processing' and r.status='approved' then
   update public.payout_requests set status='processing',processing_at=now(),decided_by=auth.uid(),updated_at=now() where id=p_id; return 'processing';
 elsif p_action='reject' and r.status in('pending','approved','processing') then
   if p_reason is null or length(trim(p_reason))<3 then return 'reason_required'; end if;
   update public.payout_requests set status='rejected',decided_at=now(),decided_by=auth.uid(),failure_reason=trim(p_reason),updated_at=now() where id=p_id; return 'rejected';
 elsif p_action='failed' and r.status in('approved','processing') then
   update public.payout_requests set status='failed',decided_at=now(),decided_by=auth.uid(),failure_reason=p_reason,updated_at=now() where id=p_id; return 'failed';
 elsif p_action='paid' and r.status='processing' then
   if p_ref is null or length(trim(p_ref))<6 then return 'ref_required'; end if;
   update public.payout_requests set status='paid',utr_ref=trim(p_ref),paid_at=now(),decided_at=now(),decided_by=auth.uid(),updated_at=now() where id=p_id; return 'paid';
 else return 'invalid_state:'||r.status; end if;
end $$;
revoke all on function public.admin_decide_payout(uuid,text,text,text) from public,anon;
grant execute on function public.admin_decide_payout(uuid,text,text,text) to authenticated;

-- ===== DUMMY SEED (staging only) =====
-- admin ...0001 | eligible creator ...0002 | other/unauthorized ...0003 | ineligible ...0004
insert into public.profiles(id,username,display_name,role,is_admin,monetization_status) values
 ('ffffffff-ffff-4fff-8fff-000000000001','staging_admin','Staging Admin','admin',true,'not_eligible'),
 ('ffffffff-ffff-4fff-8fff-000000000002','staging_creator','Test Creator','user',false,'approved'),
 ('ffffffff-ffff-4fff-8fff-000000000003','staging_other','Other User','user',false,'approved'),
 ('ffffffff-ffff-4fff-8fff-000000000004','staging_ineligible','Ineligible User','user',false,'not_eligible')
on conflict(id) do nothing;

-- 10,000 dummy fans: first 5,000 follow creator; all 10,000 like creator post
insert into public.profiles(id,username,display_name)
select ('00000000-0000-4000-8000-'||lpad(to_hex(i),12,'0'))::uuid,
       'fan_'||i, 'Fan '||i
from generate_series(1,10000) i
on conflict(id) do nothing;

insert into public.follows(follower_id,following_id,status)
select ('00000000-0000-4000-8000-'||lpad(to_hex(i),12,'0'))::uuid,
       'ffffffff-ffff-4fff-8fff-000000000002','accepted'
from generate_series(1,5000) i
on conflict do nothing;

insert into public.posts(id,author_id,body)
values('ffffffff-ffff-4fff-8fff-000000000010',
       'ffffffff-ffff-4fff-8fff-000000000002','staging dummy post')
on conflict(id) do nothing;

insert into public.likes(post_id,user_id)
select 'ffffffff-ffff-4fff-8fff-000000000010',
       ('00000000-0000-4000-8000-'||lpad(to_hex(i),12,'0'))::uuid
from generate_series(1,10000) i
on conflict do nothing;

-- Dummy credited balances: creator Rs.1,500; other Rs.500 (below minimum path)
insert into public.earning_ledger(user_id,kind,amount_paise,status,source_ref,note,credited_at) values
 ('ffffffff-ffff-4fff-8fff-000000000002','monetisation',150000,'credited','staging-seed-creator','DUMMY staging credit',now()),
 ('ffffffff-ffff-4fff-8fff-000000000003','monetisation',50000,'credited','staging-seed-other','DUMMY staging credit',now())
on conflict do nothing;
commit;

-- Verify after run (expect followers=5000, likes=10000):
-- select count(*) followers from public.follows
--  where following_id='ffffffff-ffff-4fff-8fff-000000000002' and status='accepted';
-- select count(*) likes from public.likes
--  where post_id='ffffffff-ffff-4fff-8fff-000000000010';
-- select username,role,monetization_status from public.profiles
--  where username like 'staging_%' order by username;
