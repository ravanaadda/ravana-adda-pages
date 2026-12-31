-- RAVANA ADDA STAGING ONLY -- payment tests. Run AFTER staging-payment-schema.
-- Run blocks ONE BY ONE in staging SQL Editor; record actual output each time.
-- Impersonation uses role=authenticated + JWT claims so auth.uid()/RLS apply.
-- Reset (postgres role, staging only) before a fresh run:
--   delete from public.payout_requests where user_id like 'ffffffff%';
--   delete from public.payout_details  where user_id like 'ffffffff%';
-- IDs: admin ...0001, creator ...0002, other ...0003, ineligible ...0004

-- ===== A. Creator: invalid UPI, name mismatch, valid save, balance =====
begin;
set local role authenticated;
select set_config('request.jwt.claim.sub','ffffffff-ffff-4fff-8fff-000000000002',true);
select set_config('request.jwt.claims','{"sub":"ffffffff-ffff-4fff-8fff-000000000002","role":"authenticated"}',true);
select public.save_payout_details('not-an-upi','Test Creator') as expect_invalid_upi;
select public.save_payout_details('testcreator@okbank','Wrong Name') as expect_name_mismatch;
select public.save_payout_details('testcreator@okbank','Test Creator') as expect_saved;
select public.my_balance_paise() as expect_150000;
commit;

-- ===== B. Creator: request, duplicate, reserved balance =====
begin;
set local role authenticated;
select set_config('request.jwt.claim.sub','ffffffff-ffff-4fff-8fff-000000000002',true);
select set_config('request.jwt.claims','{"sub":"ffffffff-ffff-4fff-8fff-000000000002","role":"authenticated"}',true);
select public.request_payout() as expect_requested_RA_ref;
select public.request_payout() as expect_already_pending;
select public.my_balance_paise() as expect_0_reserved;
select id,amount_paise,status,txn_ref,utr_ref,upi_id_masked
  from public.payout_requests; -- own row only (RLS)
commit;
-- Simultaneous test: run request_payout() for creator in TWO SQL Editor
-- sessions at the same time after a reset; expect one requested:RA...,
-- the other already_pending (advisory lock + payout_one_open_uidx).

-- ===== C. Other user: cannot see creator payout/UPI, cannot admin-decide =====
begin;
set local role authenticated;
select set_config('request.jwt.claim.sub','ffffffff-ffff-4fff-8fff-000000000003',true);
select set_config('request.jwt.claims','{"sub":"ffffffff-ffff-4fff-8fff-000000000003","role":"authenticated"}',true);
select count(*) as expect_0_creator_payouts_visible from public.payout_requests
 where user_id='ffffffff-ffff-4fff-8fff-000000000002';
select count(*) as expect_0_creator_upi_visible from public.payout_details
 where user_id='ffffffff-ffff-4fff-8fff-000000000002';
select public.request_payout() as expect_not_eligible; -- 0 followers/likes
commit;
-- Admin action as other user: expect ERROR 42501 'admin only' (run separately,
-- it aborts its transaction). Replace <PAYOUT_ID> with id from block B.
-- begin; set local role authenticated;
-- select set_config('request.jwt.claim.sub','ffffffff-ffff-4fff-8fff-000000000003',true);
-- select set_config('request.jwt.claims','{"sub":"ffffffff-ffff-4fff-8fff-000000000003","role":"authenticated"}',true);
-- select public.admin_decide_payout('<PAYOUT_ID>','approve');
-- rollback;

-- ===== D. Ineligible user =====
begin;
set local role authenticated;
select set_config('request.jwt.claim.sub','ffffffff-ffff-4fff-8fff-000000000004',true);
select set_config('request.jwt.claims','{"sub":"ffffffff-ffff-4fff-8fff-000000000004","role":"authenticated"}',true);
select public.save_payout_details('ineligible@okbank','Ineligible User') as expect_not_approved;
select public.request_payout() as expect_not_eligible;
commit;

-- ===== E. Admin: Pending->Approved->Processing->Paid (UTR separate) =====
-- Replace <PAYOUT_ID>. Paid before processing / without UTR must fail first.
begin;
set local role authenticated;
select set_config('request.jwt.claim.sub','ffffffff-ffff-4fff-8fff-000000000001',true);
select set_config('request.jwt.claims','{"sub":"ffffffff-ffff-4fff-8fff-000000000001","role":"authenticated"}',true);
select public.admin_decide_payout('<PAYOUT_ID>','paid','UTRSTAGING123') as expect_invalid_state_pending;
select public.admin_decide_payout('<PAYOUT_ID>','approve') as expect_approved;
select public.admin_decide_payout('<PAYOUT_ID>','paid','UTRSTAGING123') as expect_invalid_state_approved;
select public.admin_decide_payout('<PAYOUT_ID>','processing') as expect_processing;
select public.admin_decide_payout('<PAYOUT_ID>','paid') as expect_ref_required;
select public.admin_decide_payout('<PAYOUT_ID>','paid','UTRSTAGING123') as expect_paid;
select status,txn_ref,utr_ref,approved_at,processing_at,paid_at,decided_by
  from public.payout_requests where id='<PAYOUT_ID>';
  -- txn_ref must still be original RA..., utr_ref=UTRSTAGING123
commit;

-- ===== F. Reject restores balance (fresh request first) =====
-- After reset + block A/B, as admin reject with reason; then as creator
-- my_balance_paise() must be 150000 again. Reject without reason:
-- expect reason_required. Same pattern for 'failed' from approved/processing.

-- ===== G. UPI change hold =====
-- As creator after block A: save a different UPI -> 'saved', then
-- request_payout() -> 'upi_hold' (3-day hold). Reset payout_details after.

-- ===== H. Anon =====
begin;
set local role anon;
select count(*) from public.payout_requests; -- expect permission denied
rollback;
