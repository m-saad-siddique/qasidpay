SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: citext; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public;


--
-- Name: EXTENSION citext; Type: COMMENT; Schema: -; Owner: -
--

COMMENT ON EXTENSION citext IS 'data type for case-insensitive character strings';


--
-- Name: ledger_check_balanced(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.ledger_check_balanced() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE d bigint; c bigint; n int;
BEGIN
  SELECT COALESCE(SUM(amount_minor) FILTER (WHERE direction='debit'),0),
         COALESCE(SUM(amount_minor) FILTER (WHERE direction='credit'),0),
         COUNT(*)
    INTO d, c, n FROM postings WHERE journal_entry_id = NEW.id;
  IF n < 2 OR d <> c THEN
    RAISE EXCEPTION 'unbalanced journal entry %: debits=% credits=% lines=%', NEW.id, d, c, n
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END $$;


--
-- Name: ledger_forbid_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.ledger_forbid_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_TABLE_NAME = 'journal_entries' AND TG_OP = 'UPDATE' THEN
    IF OLD.ledger_block_id IS NULL AND NEW.ledger_block_id IS NOT NULL
       AND (to_jsonb(OLD) - 'ledger_block_id') = (to_jsonb(NEW) - 'ledger_block_id') THEN
      RETURN NEW;   -- sealing: the one allowed change
    END IF;
  END IF;
  RAISE EXCEPTION 'ledger history is append-only (% on %)', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'restrict_violation';
END $$;


--
-- Name: postings_stamp_txid(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.postings_stamp_txid() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  NEW.txid := pg_current_xact_id();   -- never trust a client-supplied value
  RETURN NEW;
END $$;


--
-- Name: w8_bank_transfer_hold_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.w8_bank_transfer_hold_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF OLD.status = 'awaiting_approval' AND NEW.status NOT IN ('awaiting_approval', 'pending', 'failed') THEN
    RAISE EXCEPTION 'held payout % can only be released or cancelled (got %)', OLD.public_id, NEW.status
      USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.status = 'awaiting_approval' AND OLD.status IS DISTINCT FROM 'awaiting_approval' THEN
    RAISE EXCEPTION 'a payout cannot go back on hold' USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;


--
-- Name: w8_bank_transfer_release_four_eyes(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.w8_bank_transfer_release_four_eyes() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ops_approvals a
                  WHERE a.action = 'large_payout' AND a.params->>'bank_transfer_id' = NEW.id::text
                    AND a.status = 'executed' AND a.decided_by_id IS NOT NULL AND a.decided_by_id <> a.requested_by_id) THEN
    RAISE EXCEPTION 'held payout % can only be released by an executed four-eyes approval', NEW.public_id
      USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NULL;
END $$;


--
-- Name: w8_canary_hits_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.w8_canary_hits_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'canary_hits are append-only'; END IF;
  IF NEW.account_id <> OLD.account_id OR NEW.posting_id <> OLD.posting_id OR NEW.journal_entry_id <> OLD.journal_entry_id
     OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'canary_hits: only alerted_at / acknowledged_* / note may change';
  END IF;
  RETURN NEW;
END $$;


--
-- Name: w8_canary_postings(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.w8_canary_postings() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  INSERT INTO canary_hits (account_id, posting_id, journal_entry_id, created_at)
  SELECT n.account_id, n.id, n.journal_entry_id, now()
    FROM new_postings n JOIN canary_accounts c ON c.account_id = n.account_id;
  RETURN NULL;
END $$;


--
-- Name: w8_money_out_freeze_four_eyes(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.w8_money_out_freeze_four_eyes() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ops_approvals a
                  WHERE a.id = NEW.clear_approval_id AND a.action = 'freeze_clear' AND a.status = 'executed'
                    AND a.params->>'freeze_id' = NEW.id::text
                    AND a.decided_by_id IS NOT NULL AND a.decided_by_id <> a.requested_by_id
                    AND a.decided_by_id = NEW.cleared_by_id) THEN
    RAISE EXCEPTION 'money-out freeze % can only be cleared by an executed four-eyes approval', NEW.id
      USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NULL;
END $$;


--
-- Name: w8_money_out_freeze_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.w8_money_out_freeze_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'money-out freezes are history (DELETE refused)' USING ERRCODE = 'restrict_violation';
  END IF;
  IF OLD.status = 'cleared' THEN
    RAISE EXCEPTION 'a cleared money-out freeze is history' USING ERRCODE = 'restrict_violation';
  END IF;
  IF (to_jsonb(OLD) - ARRAY['status','checks','violations_count','clear_approval_id','cleared_by_id','cleared_at','updated_at'])
     <> (to_jsonb(NEW) - ARRAY['status','checks','violations_count','clear_approval_id','cleared_by_id','cleared_at','updated_at']) THEN
    RAISE EXCEPTION 'money-out freeze: only the violation list and the clear fields may change' USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.status = 'active' AND (NEW.clear_approval_id IS NOT NULL OR NEW.cleared_by_id IS NOT NULL) THEN
    RAISE EXCEPTION 'money-out freeze: clear fields only with status cleared' USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: accounts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.accounts (
    id bigint NOT NULL,
    code character varying NOT NULL,
    name character varying NOT NULL,
    kind character varying NOT NULL,
    mode character varying NOT NULL,
    currency character varying DEFAULT 'PKR'::character varying NOT NULL,
    user_id bigint,
    merchant_id bigint,
    allow_negative boolean DEFAULT false NOT NULL,
    track_balance boolean DEFAULT true NOT NULL,
    balance_minor bigint DEFAULT 0 NOT NULL,
    lock_version integer DEFAULT 0 NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT accounts_kind_valid CHECK (((kind)::text = ANY (ARRAY[('asset'::character varying)::text, ('liability'::character varying)::text, ('revenue'::character varying)::text, ('equity'::character varying)::text]))),
    CONSTRAINT accounts_mode_valid CHECK (((mode)::text = ANY (ARRAY[('test'::character varying)::text, ('live'::character varying)::text]))),
    CONSTRAINT accounts_no_overdraft CHECK ((allow_negative OR (balance_minor >= 0)))
);


--
-- Name: accounts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.accounts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: accounts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.accounts_id_seq OWNED BY public.accounts.id;


--
-- Name: api_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.api_keys (
    id bigint NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    prefix character varying NOT NULL,
    token_digest character varying NOT NULL,
    last_used_at timestamp(6) without time zone,
    revoked_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    expires_at timestamp(6) without time zone,
    rolled_to_id bigint,
    signing_secret text,
    require_signature boolean DEFAULT false NOT NULL,
    CONSTRAINT api_keys_mode_valid CHECK (((mode)::text = ANY (ARRAY[('test'::character varying)::text, ('live'::character varying)::text])))
);


--
-- Name: api_keys_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.api_keys_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: api_keys_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.api_keys_id_seq OWNED BY public.api_keys.id;


--
-- Name: ar_internal_metadata; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ar_internal_metadata (
    key character varying NOT NULL,
    value character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: audit_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_logs (
    id bigint NOT NULL,
    user_id bigint,
    action character varying NOT NULL,
    subject character varying,
    ip_address character varying,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    prev_hash character varying NOT NULL,
    row_hash character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: audit_logs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.audit_logs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: audit_logs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.audit_logs_id_seq OWNED BY public.audit_logs.id;


--
-- Name: balance_checkpoints; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.balance_checkpoints (
    id bigint NOT NULL,
    account_id bigint NOT NULL,
    txid_horizon xid8 NOT NULL,
    balance_minor bigint NOT NULL,
    postings_count bigint NOT NULL,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: balance_checkpoints_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.balance_checkpoints_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: balance_checkpoints_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.balance_checkpoints_id_seq OWNED BY public.balance_checkpoints.id;


--
-- Name: bank_transfers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.bank_transfers (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    direction character varying NOT NULL,
    mode character varying NOT NULL,
    status character varying NOT NULL,
    amount_minor bigint NOT NULL,
    iban_masked character varying,
    user_id bigint,
    merchant_id bigint,
    external_ref character varying,
    journal_entry_id bigint,
    completion_entry_id bigint,
    attempts integer DEFAULT 0 NOT NULL,
    failure_reason character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    kind character varying DEFAULT 'withdrawal'::character varying NOT NULL,
    fee_minor bigint DEFAULT 0 NOT NULL,
    rail character varying,
    beneficiary_id bigint,
    on_demand boolean DEFAULT false NOT NULL,
    CONSTRAINT bank_transfers_held_never_sent CHECK ((((status)::text <> 'awaiting_approval'::text) OR (external_ref IS NULL)))
);


--
-- Name: bank_transfers_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.bank_transfers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: bank_transfers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.bank_transfers_id_seq OWNED BY public.bank_transfers.id;


--
-- Name: beneficiaries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.beneficiaries (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    nickname character varying NOT NULL,
    kind character varying DEFAULT 'iban'::character varying NOT NULL,
    iban text,
    raast_alias character varying,
    iban_masked character varying NOT NULL,
    bank_name character varying,
    account_title character varying,
    verified_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: beneficiaries_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.beneficiaries_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: beneficiaries_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.beneficiaries_id_seq OWNED BY public.beneficiaries.id;


--
-- Name: bill_payments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.bill_payments (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    bank_transfer_id bigint,
    mode character varying NOT NULL,
    biller_code character varying NOT NULL,
    biller_name character varying NOT NULL,
    category character varying NOT NULL,
    consumer_number character varying NOT NULL,
    customer_name character varying,
    amount_minor bigint NOT NULL,
    status character varying DEFAULT 'processing'::character varying NOT NULL,
    receipt_no character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: bill_payments_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.bill_payments_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: bill_payments_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.bill_payments_id_seq OWNED BY public.bill_payments.id;


--
-- Name: bot_nonces; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.bot_nonces (
    id bigint NOT NULL,
    scope character varying NOT NULL,
    nonce character varying NOT NULL,
    expires_at timestamp(6) without time zone NOT NULL,
    created_at timestamp(6) without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);


--
-- Name: bot_nonces_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.bot_nonces_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: bot_nonces_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.bot_nonces_id_seq OWNED BY public.bot_nonces.id;


--
-- Name: budgets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.budgets (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    mode character varying NOT NULL,
    category character varying NOT NULL,
    limit_minor bigint NOT NULL,
    alerted_level integer DEFAULT 0 NOT NULL,
    alerted_month character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: budgets_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.budgets_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: budgets_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.budgets_id_seq OWNED BY public.budgets.id;


--
-- Name: canary_accounts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.canary_accounts (
    id bigint NOT NULL,
    account_id bigint NOT NULL,
    label character varying NOT NULL,
    created_at timestamp(6) without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);


--
-- Name: canary_accounts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.canary_accounts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: canary_accounts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.canary_accounts_id_seq OWNED BY public.canary_accounts.id;


--
-- Name: canary_hits; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.canary_hits (
    id bigint NOT NULL,
    account_id bigint NOT NULL,
    posting_id bigint NOT NULL,
    journal_entry_id bigint NOT NULL,
    alerted_at timestamp(6) without time zone,
    acknowledged_at timestamp(6) without time zone,
    acknowledged_by_id bigint,
    note character varying,
    created_at timestamp(6) without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);


--
-- Name: canary_hits_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.canary_hits_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: canary_hits_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.canary_hits_id_seq OWNED BY public.canary_hits.id;


--
-- Name: card_authorizations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.card_authorizations (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    card_id bigint NOT NULL,
    merchant_name character varying NOT NULL,
    mcc character varying DEFAULT '5999'::character varying NOT NULL,
    amount_minor bigint NOT NULL,
    captured_minor bigint DEFAULT 0 NOT NULL,
    status character varying NOT NULL,
    decline_reason character varying,
    hold_entry_id bigint,
    final_entry_id bigint,
    expires_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    channel character varying DEFAULT 'online'::character varying NOT NULL,
    fee_minor bigint DEFAULT 0 NOT NULL,
    three_ds character varying DEFAULT 'not_required'::character varying NOT NULL,
    payment_intent_id bigint,
    CONSTRAINT auth_capture_cap CHECK ((captured_minor <= amount_minor))
);


--
-- Name: card_authorizations_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.card_authorizations_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: card_authorizations_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.card_authorizations_id_seq OWNED BY public.card_authorizations.id;


--
-- Name: card_challenges; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.card_challenges (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    card_id bigint NOT NULL,
    payment_intent_id bigint NOT NULL,
    user_id bigint NOT NULL,
    amount_minor bigint NOT NULL,
    code_digest character varying NOT NULL,
    status character varying DEFAULT 'pending'::character varying NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    expires_at timestamp(6) without time zone NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: card_challenges_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.card_challenges_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: card_challenges_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.card_challenges_id_seq OWNED BY public.card_challenges.id;


--
-- Name: cards; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cards (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    mode character varying NOT NULL,
    last4 character varying NOT NULL,
    exp_month integer NOT NULL,
    exp_year integer NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    per_txn_limit_minor bigint DEFAULT 5000000 NOT NULL,
    online_enabled boolean DEFAULT true NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    pan_ciphertext text NOT NULL,
    pan_wrapped_key text NOT NULL,
    label character varying DEFAULT 'Everyday'::character varying NOT NULL,
    kind character varying DEFAULT 'standard'::character varying NOT NULL,
    locked_merchant character varying,
    daily_limit_minor bigint DEFAULT 10000000 NOT NULL,
    blocked_mccs character varying[] DEFAULT '{}'::character varying[] NOT NULL,
    atm_enabled boolean DEFAULT true NOT NULL,
    contactless_enabled boolean DEFAULT true NOT NULL,
    pan_fingerprint character varying,
    CONSTRAINT card_kind_valid CHECK (((kind)::text = ANY (ARRAY[('standard'::character varying)::text, ('single_use'::character varying)::text, ('merchant_locked'::character varying)::text])))
);


--
-- Name: cards_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cards_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: cards_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cards_id_seq OWNED BY public.cards.id;


--
-- Name: chain_anchors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chain_anchors (
    id bigint NOT NULL,
    ledger_block_id bigint NOT NULL,
    chain_id bigint NOT NULL,
    mode character varying NOT NULL,
    height bigint NOT NULL,
    block_hash character varying NOT NULL,
    chain_tx_id bigint,
    status character varying DEFAULT 'queued'::character varying NOT NULL,
    sealed_at timestamp(6) without time zone NOT NULL,
    confirmed_at timestamp(6) without time zone,
    lag_ms integer,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT chain_anchors_status_valid CHECK (((status)::text = ANY (ARRAY[('queued'::character varying)::text, ('sent'::character varying)::text, ('confirmed'::character varying)::text, ('failed'::character varying)::text])))
);


--
-- Name: chain_anchors_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.chain_anchors_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: chain_anchors_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.chain_anchors_id_seq OWNED BY public.chain_anchors.id;


--
-- Name: chain_blocks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chain_blocks (
    id bigint NOT NULL,
    chain_id bigint NOT NULL,
    number bigint NOT NULL,
    block_hash character varying NOT NULL,
    parent_hash character varying NOT NULL,
    proposer character varying,
    tx_count integer DEFAULT 0 NOT NULL,
    gas_used bigint DEFAULT 0 NOT NULL,
    minted_at timestamp(6) without time zone NOT NULL,
    observed_at timestamp(6) without time zone NOT NULL
);


--
-- Name: chain_blocks_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.chain_blocks_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: chain_blocks_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.chain_blocks_id_seq OWNED BY public.chain_blocks.id;


--
-- Name: chain_contracts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chain_contracts (
    id bigint NOT NULL,
    chain_id bigint NOT NULL,
    name character varying NOT NULL,
    address character varying NOT NULL,
    tx_hash character varying,
    block_number bigint,
    code_sha256 character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: chain_contracts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.chain_contracts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: chain_contracts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.chain_contracts_id_seq OWNED BY public.chain_contracts.id;


--
-- Name: chain_settlements; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chain_settlements (
    id bigint NOT NULL,
    chain_id bigint NOT NULL,
    reference character varying NOT NULL,
    ref_hash character varying NOT NULL,
    kind character varying NOT NULL,
    mode character varying NOT NULL,
    merchant_id bigint NOT NULL,
    merchant_hash character varying NOT NULL,
    payment_intent_id bigint,
    journal_entry_id bigint NOT NULL,
    amount_minor bigint NOT NULL,
    ledger_at timestamp(6) without time zone NOT NULL,
    origin_at timestamp(6) without time zone,
    chain_tx_id bigint,
    status character varying DEFAULT 'queued'::character varying NOT NULL,
    confirmed_at timestamp(6) without time zone,
    finality_ms integer,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT chain_settlements_kind_valid CHECK (((kind)::text = ANY (ARRAY[('instant'::character varying)::text, ('refund'::character varying)::text, ('batch'::character varying)::text]))),
    CONSTRAINT chain_settlements_positive CHECK ((amount_minor > 0)),
    CONSTRAINT chain_settlements_status_valid CHECK (((status)::text = ANY (ARRAY[('queued'::character varying)::text, ('sent'::character varying)::text, ('confirmed'::character varying)::text, ('failed'::character varying)::text])))
);


--
-- Name: chain_settlements_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.chain_settlements_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: chain_settlements_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.chain_settlements_id_seq OWNED BY public.chain_settlements.id;


--
-- Name: chain_txs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chain_txs (
    id bigint NOT NULL,
    chain_id bigint NOT NULL,
    kind character varying NOT NULL,
    status character varying DEFAULT 'signed'::character varying NOT NULL,
    from_address character varying NOT NULL,
    to_address character varying,
    nonce bigint NOT NULL,
    tx_hash character varying NOT NULL,
    raw_tx text NOT NULL,
    items_count integer DEFAULT 1 NOT NULL,
    block_number bigint,
    block_hash character varying,
    gas_used bigint,
    revert_reason character varying,
    send_attempts integer DEFAULT 0 NOT NULL,
    sent_at timestamp(6) without time zone,
    confirmed_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT chain_txs_status_valid CHECK (((status)::text = ANY (ARRAY[('signed'::character varying)::text, ('sent'::character varying)::text, ('confirmed'::character varying)::text, ('reverted'::character varying)::text])))
);


--
-- Name: chain_txs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.chain_txs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: chain_txs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.chain_txs_id_seq OWNED BY public.chain_txs.id;


--
-- Name: connect_transfers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.connect_transfers (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    platform_id bigint NOT NULL,
    destination_id bigint NOT NULL,
    payment_intent_id bigint,
    mode character varying NOT NULL,
    amount_minor bigint NOT NULL,
    reversed_minor bigint DEFAULT 0 NOT NULL,
    description character varying,
    journal_entry_id bigint,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT ctr_amounts CHECK (((amount_minor > 0) AND (reversed_minor <= amount_minor)))
);


--
-- Name: connect_transfers_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.connect_transfers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: connect_transfers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.connect_transfers_id_seq OWNED BY public.connect_transfers.id;


--
-- Name: credit_lines; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.credit_lines (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    mode character varying NOT NULL,
    limit_minor bigint NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: credit_lines_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.credit_lines_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: credit_lines_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.credit_lines_id_seq OWNED BY public.credit_lines.id;


--
-- Name: csp_reports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.csp_reports (
    id bigint NOT NULL,
    document_uri character varying,
    violated_directive character varying,
    blocked_uri character varying,
    source_file character varying,
    line_number integer,
    disposition character varying,
    user_agent character varying,
    raw jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: csp_reports_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.csp_reports_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: csp_reports_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.csp_reports_id_seq OWNED BY public.csp_reports.id;


--
-- Name: devices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.devices (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    token_digest character varying NOT NULL,
    label character varying NOT NULL,
    last_ip character varying,
    last_seen_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    fingerprint character varying,
    signals jsonb DEFAULT '{}'::jsonb NOT NULL
);


--
-- Name: devices_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.devices_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: devices_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.devices_id_seq OWNED BY public.devices.id;


--
-- Name: disputes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.disputes (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    payment_intent_id bigint NOT NULL,
    merchant_id bigint NOT NULL,
    customer_id bigint,
    mode character varying NOT NULL,
    amount_minor bigint NOT NULL,
    fee_minor bigint DEFAULT 0 NOT NULL,
    reason character varying NOT NULL,
    status character varying DEFAULT 'needs_response'::character varying NOT NULL,
    opened_by character varying DEFAULT 'customer'::character varying NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    evidence_due_by timestamp(6) without time zone NOT NULL,
    submitted_at timestamp(6) without time zone,
    closed_at timestamp(6) without time zone,
    hold_entry_id bigint,
    close_entry_id bigint,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT dispute_positive CHECK ((amount_minor > 0)),
    CONSTRAINT dispute_status_valid CHECK (((status)::text = ANY (ARRAY[('needs_response'::character varying)::text, ('under_review'::character varying)::text, ('won'::character varying)::text, ('lost'::character varying)::text])))
);


--
-- Name: disputes_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.disputes_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: disputes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.disputes_id_seq OWNED BY public.disputes.id;


--
-- Name: events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.events (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    mode character varying NOT NULL,
    merchant_id bigint,
    event_type character varying NOT NULL,
    payload jsonb NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    fanned_out_at timestamp(6) without time zone,
    trace_context character varying(64)
);


--
-- Name: events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.events_id_seq OWNED BY public.events.id;


--
-- Name: flow_cursors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.flow_cursors (
    name character varying NOT NULL,
    last_id bigint DEFAULT 0 NOT NULL,
    updated_at timestamp(6) without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);


--
-- Name: flow_stats; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.flow_stats (
    id bigint NOT NULL,
    subject_type character varying NOT NULL,
    subject_id bigint NOT NULL,
    metric character varying NOT NULL,
    mean double precision DEFAULT 0.0 NOT NULL,
    var double precision DEFAULT 0.0 NOT NULL,
    n integer DEFAULT 0 NOT NULL,
    bucket bigint,
    bucket_count integer DEFAULT 0 NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: flow_stats_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.flow_stats_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: flow_stats_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.flow_stats_id_seq OWNED BY public.flow_stats.id;


--
-- Name: fx_quotes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fx_quotes (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    recipient_id bigint,
    mode character varying NOT NULL,
    sell_currency character varying NOT NULL,
    buy_currency character varying NOT NULL,
    sell_minor bigint NOT NULL,
    buy_minor bigint NOT NULL,
    cover_minor bigint NOT NULL,
    spread_minor bigint NOT NULL,
    rate character varying NOT NULL,
    mid_rate character varying NOT NULL,
    spread_bps integer NOT NULL,
    expires_at timestamp(6) without time zone NOT NULL,
    status character varying DEFAULT 'open'::character varying NOT NULL,
    used_at timestamp(6) without time zone,
    journal_entry_id bigint,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT fxq_amounts CHECK (((sell_minor > 0) AND (buy_minor > 0) AND (spread_minor >= 0) AND ((cover_minor + spread_minor) = sell_minor))),
    CONSTRAINT fxq_status_valid CHECK (((status)::text = ANY (ARRAY[('open'::character varying)::text, ('used'::character varying)::text, ('expired'::character varying)::text])))
);


--
-- Name: fx_quotes_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.fx_quotes_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: fx_quotes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.fx_quotes_id_seq OWNED BY public.fx_quotes.id;


--
-- Name: honeytokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.honeytokens (
    id bigint NOT NULL,
    kind character varying NOT NULL,
    label character varying NOT NULL,
    token_digest character varying NOT NULL,
    user_id bigint,
    hits_count integer DEFAULT 0 NOT NULL,
    last_hit_at timestamp(6) without time zone,
    last_hit_ip character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: honeytokens_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.honeytokens_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: honeytokens_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.honeytokens_id_seq OWNED BY public.honeytokens.id;


--
-- Name: idempotency_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.idempotency_keys (
    id bigint NOT NULL,
    scope character varying NOT NULL,
    key character varying NOT NULL,
    fingerprint character varying NOT NULL,
    status character varying DEFAULT 'started'::character varying NOT NULL,
    response_status integer,
    response_body jsonb,
    locked_until timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: idempotency_keys_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.idempotency_keys_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: idempotency_keys_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.idempotency_keys_id_seq OWNED BY public.idempotency_keys.id;


--
-- Name: inbound_webhooks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.inbound_webhooks (
    id bigint NOT NULL,
    provider character varying NOT NULL,
    external_id character varying NOT NULL,
    payload jsonb NOT NULL,
    processed_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error character varying
);


--
-- Name: inbound_webhooks_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.inbound_webhooks_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: inbound_webhooks_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.inbound_webhooks_id_seq OWNED BY public.inbound_webhooks.id;


--
-- Name: invoices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.invoices (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    token character varying NOT NULL,
    number character varying NOT NULL,
    merchant_id bigint NOT NULL,
    user_id bigint,
    subscription_id bigint,
    payment_intent_id bigint,
    mode character varying NOT NULL,
    customer_name character varying,
    customer_email character varying,
    amount_minor bigint NOT NULL,
    line_items jsonb DEFAULT '[]'::jsonb NOT NULL,
    memo character varying,
    status character varying DEFAULT 'open'::character varying NOT NULL,
    due_date date NOT NULL,
    period_start timestamp(6) without time zone,
    period_end timestamp(6) without time zone,
    paid_at timestamp(6) without time zone,
    attempt_count integer DEFAULT 0 NOT NULL,
    reminders_sent integer DEFAULT 0 NOT NULL,
    last_reminder_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT invoice_amount_min CHECK ((amount_minor >= 100)),
    CONSTRAINT invoice_status_valid CHECK (((status)::text = ANY (ARRAY[('draft'::character varying)::text, ('open'::character varying)::text, ('paid'::character varying)::text, ('void'::character varying)::text, ('uncollectible'::character varying)::text])))
);


--
-- Name: invoices_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.invoices_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: invoices_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.invoices_id_seq OWNED BY public.invoices.id;


--
-- Name: journal_entries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.journal_entries (
    id bigint NOT NULL,
    kind character varying NOT NULL,
    mode character varying NOT NULL,
    reference character varying NOT NULL,
    description character varying,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    entry_hash character varying NOT NULL,
    ledger_block_id bigint,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: journal_entries_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.journal_entries_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: journal_entries_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.journal_entries_id_seq OWNED BY public.journal_entries.id;


--
-- Name: kyc_applications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kyc_applications (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    ops_approval_id bigint,
    target_tier integer NOT NULL,
    full_name character varying,
    father_name character varying,
    cnic text,
    date_of_birth date,
    address text,
    cnic_issue_date date,
    occupation character varying,
    source_of_funds character varying,
    nadra_status character varying DEFAULT 'pending'::character varying NOT NULL,
    nadra_score integer,
    nadra_ref character varying,
    status character varying DEFAULT 'submitted'::character varying NOT NULL,
    rejection_reason character varying,
    decided_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    pii_sealed text,
    bvs_status character varying,
    bvs_score integer,
    bvs_ref character varying,
    liveness_score integer,
    selfie_sha256 character varying,
    document_sha256 character varying,
    bvs_checked_at timestamp(6) without time zone
);


--
-- Name: kyc_applications_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.kyc_applications_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: kyc_applications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.kyc_applications_id_seq OWNED BY public.kyc_applications.id;


--
-- Name: ledger_audit_records; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ledger_audit_records (
    id bigint NOT NULL,
    journal_entry_id bigint NOT NULL,
    mode character varying NOT NULL,
    reference character varying NOT NULL,
    kind character varying NOT NULL,
    lines_digest character varying(64) NOT NULL,
    entry_hash character varying(64) NOT NULL,
    mac character varying(64) NOT NULL,
    key_version integer NOT NULL,
    backfilled boolean DEFAULT false NOT NULL,
    txid xid8 DEFAULT pg_current_xact_id() NOT NULL,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: ledger_audit_records_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.ledger_audit_records_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: ledger_audit_records_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.ledger_audit_records_id_seq OWNED BY public.ledger_audit_records.id;


--
-- Name: ledger_audit_seals; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ledger_audit_seals (
    id bigint NOT NULL,
    mode character varying NOT NULL,
    seq bigint NOT NULL,
    txid_from bigint NOT NULL,
    txid_to bigint NOT NULL,
    first_record_id bigint NOT NULL,
    last_record_id bigint NOT NULL,
    records_count integer NOT NULL,
    prev_head character varying(64) NOT NULL,
    head character varying(64) NOT NULL,
    signer character varying NOT NULL,
    key_version integer NOT NULL,
    signature text NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT ledger_audit_seals_range CHECK (((txid_from < txid_to) AND (records_count > 0)))
);


--
-- Name: ledger_audit_seals_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.ledger_audit_seals_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: ledger_audit_seals_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.ledger_audit_seals_id_seq OWNED BY public.ledger_audit_seals.id;


--
-- Name: ledger_blocks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ledger_blocks (
    id bigint NOT NULL,
    height bigint NOT NULL,
    mode character varying NOT NULL,
    prev_hash character varying NOT NULL,
    merkle_root character varying NOT NULL,
    block_hash character varying NOT NULL,
    entries_count integer NOT NULL,
    first_entry_id bigint NOT NULL,
    last_entry_id bigint NOT NULL,
    sealed_at timestamp(6) without time zone NOT NULL,
    audit_seal_id bigint,
    audit_head character varying
);


--
-- Name: ledger_blocks_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.ledger_blocks_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: ledger_blocks_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.ledger_blocks_id_seq OWNED BY public.ledger_blocks.id;


--
-- Name: ledger_monitor_states; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ledger_monitor_states (
    mode character varying NOT NULL,
    audit_txid bigint,
    entry_id bigint DEFAULT 0 NOT NULL,
    checkpoint_id bigint DEFAULT 0 NOT NULL,
    seal_seq bigint DEFAULT 0 NOT NULL,
    runs bigint DEFAULT 0 NOT NULL,
    last_run_at timestamp(6) without time zone,
    last_ms integer,
    last_ok boolean,
    last_result jsonb DEFAULT '{}'::jsonb NOT NULL,
    updated_at timestamp(6) without time zone DEFAULT now() NOT NULL
);


--
-- Name: mandates; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mandates (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    max_amount_minor bigint NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    consent_text character varying NOT NULL,
    consented_at timestamp(6) without time zone NOT NULL,
    consent_ip character varying,
    revoked_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: mandates_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.mandates_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: mandates_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.mandates_id_seq OWNED BY public.mandates.id;


--
-- Name: merchant_breakers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.merchant_breakers (
    id bigint NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    state character varying DEFAULT 'closed'::character varying NOT NULL,
    reason character varying,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    tripped_at timestamp(6) without time zone,
    cooldown_until timestamp(6) without time zone,
    probes_left integer DEFAULT 0 NOT NULL,
    trips_count integer DEFAULT 0 NOT NULL,
    window_started_at timestamp(6) without time zone,
    window_refunds integer DEFAULT 0 NOT NULL,
    window_refund_minor bigint DEFAULT 0 NOT NULL,
    refused_count bigint DEFAULT 0 NOT NULL,
    reset_by_id bigint,
    reset_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT merchant_breakers_open_has_cooldown CHECK ((((state)::text = 'closed'::text) OR ((tripped_at IS NOT NULL) AND (cooldown_until IS NOT NULL)))),
    CONSTRAINT merchant_breakers_state_valid CHECK (((state)::text = ANY (ARRAY[('closed'::character varying)::text, ('open'::character varying)::text, ('half_open'::character varying)::text])))
);


--
-- Name: merchant_breakers_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.merchant_breakers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: merchant_breakers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.merchant_breakers_id_seq OWNED BY public.merchant_breakers.id;


--
-- Name: merchants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.merchants (
    id bigint NOT NULL,
    user_id bigint,
    name character varying NOT NULL,
    public_id character varying NOT NULL,
    fee_bps integer DEFAULT 250 NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    settlement_iban character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    settlement_speed character varying DEFAULT 'daily'::character varying NOT NULL,
    platform_id bigint,
    mcc character varying DEFAULT '5999'::character varying NOT NULL,
    payout_schedule character varying DEFAULT 'daily'::character varying NOT NULL,
    payout_weekday integer DEFAULT 5 NOT NULL,
    reserve_bps integer DEFAULT 0 NOT NULL,
    reserve_days integer DEFAULT 0 NOT NULL,
    risk_score integer DEFAULT 0 NOT NULL,
    email character varying,
    frozen_at timestamp(6) without time zone,
    require_signed_requests boolean DEFAULT false NOT NULL,
    CONSTRAINT merchant_owner_or_platform CHECK (((user_id IS NOT NULL) OR (platform_id IS NOT NULL))),
    CONSTRAINT merchant_payout_schedule_valid CHECK (((payout_schedule)::text = ANY (ARRAY[('daily'::character varying)::text, ('weekly'::character varying)::text, ('manual'::character varying)::text]))),
    CONSTRAINT merchant_reserve_sane CHECK (((reserve_bps >= 0) AND (reserve_bps <= 5000))),
    CONSTRAINT merchants_fee_sane CHECK (((fee_bps >= 0) AND (fee_bps <= 1000))),
    CONSTRAINT merchants_settlement_speed_valid CHECK (((settlement_speed)::text = ANY (ARRAY[('instant'::character varying)::text, ('daily'::character varying)::text])))
);


--
-- Name: merchants_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.merchants_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: merchants_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.merchants_id_seq OWNED BY public.merchants.id;


--
-- Name: mobile_devices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mobile_devices (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    platform character varying NOT NULL,
    model character varying,
    os_version character varying,
    app_version character varying,
    label character varying NOT NULL,
    device_public_key text NOT NULL,
    presence_public_key text NOT NULL,
    device_key_digest character varying NOT NULL,
    security_level character varying DEFAULT 'unknown'::character varying NOT NULL,
    attestation_verdict character varying DEFAULT 'unverified'::character varying NOT NULL,
    attestation jsonb DEFAULT '{}'::jsonb NOT NULL,
    risk_level character varying DEFAULT 'low'::character varying NOT NULL,
    signals jsonb DEFAULT '{}'::jsonb NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    revoked_at timestamp(6) without time zone,
    revoked_reason character varying,
    token_family character varying NOT NULL,
    cooling_off_until timestamp(6) without time zone,
    push_provider character varying,
    push_token text,
    app_attest_key_id character varying,
    app_attest_counter bigint,
    attested_at timestamp(6) without time zone,
    last_seen_at timestamp(6) without time zone,
    last_ip character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT mobile_devices_platform CHECK (((platform)::text = ANY (ARRAY[('android'::character varying)::text, ('ios'::character varying)::text]))),
    CONSTRAINT mobile_devices_revoked_at CHECK ((((status)::text <> 'revoked'::text) OR (revoked_at IS NOT NULL))),
    CONSTRAINT mobile_devices_risk CHECK (((risk_level)::text = ANY (ARRAY[('low'::character varying)::text, ('medium'::character varying)::text, ('high'::character varying)::text]))),
    CONSTRAINT mobile_devices_status CHECK (((status)::text = ANY (ARRAY[('active'::character varying)::text, ('revoked'::character varying)::text])))
);


--
-- Name: mobile_devices_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.mobile_devices_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: mobile_devices_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.mobile_devices_id_seq OWNED BY public.mobile_devices.id;


--
-- Name: mobile_enrollments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mobile_enrollments (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    token_digest character varying NOT NULL,
    challenge character varying NOT NULL,
    auth_method character varying NOT NULL,
    second_factor boolean DEFAULT false NOT NULL,
    expires_at timestamp(6) without time zone NOT NULL,
    used_at timestamp(6) without time zone,
    ip character varying,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: mobile_enrollments_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.mobile_enrollments_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: mobile_enrollments_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.mobile_enrollments_id_seq OWNED BY public.mobile_enrollments.id;


--
-- Name: mobile_nonces; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mobile_nonces (
    mobile_device_id bigint NOT NULL,
    nonce character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: mobile_push_cursors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mobile_push_cursors (
    name character varying NOT NULL,
    last_id bigint DEFAULT 0 NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: mobile_push_messages; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mobile_push_messages (
    id bigint NOT NULL,
    mobile_device_id bigint NOT NULL,
    notification_id bigint NOT NULL,
    provider character varying NOT NULL,
    status character varying DEFAULT 'queued'::character varying NOT NULL,
    delivered_at timestamp(6) without time zone,
    error character varying,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: mobile_push_messages_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.mobile_push_messages_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: mobile_push_messages_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.mobile_push_messages_id_seq OWNED BY public.mobile_push_messages.id;


--
-- Name: mobile_refresh_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mobile_refresh_tokens (
    id bigint NOT NULL,
    mobile_device_id bigint NOT NULL,
    family character varying NOT NULL,
    digest character varying NOT NULL,
    expires_at timestamp(6) without time zone NOT NULL,
    absolute_expires_at timestamp(6) without time zone NOT NULL,
    used_at timestamp(6) without time zone,
    revoked_at timestamp(6) without time zone,
    replaced_by_id bigint,
    created_at timestamp(6) without time zone NOT NULL
);


--
-- Name: mobile_refresh_tokens_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.mobile_refresh_tokens_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: mobile_refresh_tokens_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.mobile_refresh_tokens_id_seq OWNED BY public.mobile_refresh_tokens.id;


--
-- Name: money_out_freezes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.money_out_freezes (
    id bigint NOT NULL,
    mode character varying NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    reason text NOT NULL,
    checks jsonb DEFAULT '[]'::jsonb NOT NULL,
    violations_count integer DEFAULT 1 NOT NULL,
    engaged_at timestamp(6) without time zone NOT NULL,
    clear_approval_id bigint,
    cleared_by_id bigint,
    cleared_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT money_out_freezes_cleared_has_approval CHECK ((((status)::text = 'active'::text) OR ((clear_approval_id IS NOT NULL) AND (cleared_by_id IS NOT NULL) AND (cleared_at IS NOT NULL)))),
    CONSTRAINT money_out_freezes_mode_valid CHECK (((mode)::text = ANY (ARRAY[('test'::character varying)::text, ('live'::character varying)::text]))),
    CONSTRAINT money_out_freezes_status_valid CHECK (((status)::text = ANY (ARRAY[('active'::character varying)::text, ('cleared'::character varying)::text])))
);


--
-- Name: money_out_freezes_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.money_out_freezes_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: money_out_freezes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.money_out_freezes_id_seq OWNED BY public.money_out_freezes.id;


--
-- Name: notifications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.notifications (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    kind character varying NOT NULL,
    title character varying NOT NULL,
    body character varying,
    url character varying,
    read_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    pushed_at timestamp(6) without time zone
);


--
-- Name: notifications_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.notifications_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: notifications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.notifications_id_seq OWNED BY public.notifications.id;


--
-- Name: ops_approvals; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ops_approvals (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    action character varying NOT NULL,
    params jsonb DEFAULT '{}'::jsonb NOT NULL,
    reason text NOT NULL,
    status character varying DEFAULT 'pending'::character varying NOT NULL,
    requested_by_id bigint NOT NULL,
    decided_by_id bigint,
    result jsonb DEFAULT '{}'::jsonb NOT NULL,
    decided_at timestamp(6) without time zone,
    expires_at timestamp(6) without time zone NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT ops_approvals_action_valid CHECK (((action)::text = ANY (ARRAY[('ledger_reversal'::character varying)::text, ('settlement_rerun'::character varying)::text, ('kyc_tier_change'::character varying)::text, ('freeze_clear'::character varying)::text, ('large_payout'::character varying)::text]))),
    CONSTRAINT ops_approvals_four_eyes CHECK (((decided_by_id IS NULL) OR (decided_by_id <> requested_by_id))),
    CONSTRAINT ops_approvals_status_valid CHECK (((status)::text = ANY (ARRAY[('pending'::character varying)::text, ('executed'::character varying)::text, ('rejected'::character varying)::text, ('failed'::character varying)::text, ('expired'::character varying)::text])))
);


--
-- Name: ops_approvals_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.ops_approvals_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: ops_approvals_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.ops_approvals_id_seq OWNED BY public.ops_approvals.id;


--
-- Name: payment_intents; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.payment_intents (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    amount_minor bigint NOT NULL,
    fee_minor bigint DEFAULT 0 NOT NULL,
    refunded_minor bigint DEFAULT 0 NOT NULL,
    currency character varying DEFAULT 'PKR'::character varying NOT NULL,
    status character varying DEFAULT 'requires_payment'::character varying NOT NULL,
    description character varying,
    client_secret_digest character varying NOT NULL,
    customer_id bigint,
    journal_entry_id bigint,
    failure_code character varying,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    lock_version integer DEFAULT 0 NOT NULL,
    succeeded_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    settlement_state character varying,
    settled_at timestamp(6) without time zone,
    settlement_entry_id bigint,
    payment_link_id bigint,
    capture_method character varying DEFAULT 'automatic'::character varying NOT NULL,
    amount_authorized_minor bigint,
    amount_capturable_minor bigint DEFAULT 0 NOT NULL,
    capture_before timestamp(6) without time zone,
    captured_at timestamp(6) without time zone,
    hold_entry_id bigint,
    application_fee_minor bigint DEFAULT 0 NOT NULL,
    transfer_destination_id bigint,
    payment_method character varying DEFAULT 'wallet'::character varying NOT NULL,
    card_id bigint,
    invoice_id bigint,
    customer_email character varying,
    trace_context character varying(64),
    CONSTRAINT pi_app_fee_cap CHECK (((application_fee_minor >= 0) AND (application_fee_minor <= amount_minor))),
    CONSTRAINT pi_capture_method_valid CHECK (((capture_method)::text = ANY (ARRAY[('automatic'::character varying)::text, ('manual'::character varying)::text]))),
    CONSTRAINT pi_positive CHECK ((amount_minor > 0)),
    CONSTRAINT pi_refund_cap CHECK ((refunded_minor <= amount_minor)),
    CONSTRAINT pi_settlement_state_valid CHECK (((settlement_state IS NULL) OR ((settlement_state)::text = ANY (ARRAY[('due'::character varying)::text, ('settled'::character varying)::text])))),
    CONSTRAINT pi_status_valid CHECK (((status)::text = ANY (ARRAY[('requires_payment'::character varying)::text, ('requires_action'::character varying)::text, ('requires_capture'::character varying)::text, ('processing'::character varying)::text, ('succeeded'::character varying)::text, ('failed'::character varying)::text, ('canceled'::character varying)::text, ('refunded'::character varying)::text, ('partially_refunded'::character varying)::text])))
);


--
-- Name: payment_intents_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.payment_intents_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: payment_intents_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.payment_intents_id_seq OWNED BY public.payment_intents.id;


--
-- Name: payment_links; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.payment_links (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    amount_minor bigint,
    min_amount_minor bigint DEFAULT 100 NOT NULL,
    max_amount_minor bigint DEFAULT 100000000 NOT NULL,
    currency character varying DEFAULT 'PKR'::character varying NOT NULL,
    description character varying,
    max_uses integer,
    uses_count integer DEFAULT 0 NOT NULL,
    capture_method character varying DEFAULT 'automatic'::character varying NOT NULL,
    expires_at timestamp(6) without time zone,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT plink_amount_min CHECK (((amount_minor IS NULL) OR (amount_minor >= 100))),
    CONSTRAINT plink_status_valid CHECK (((status)::text = ANY (ARRAY[('active'::character varying)::text, ('inactive'::character varying)::text, ('completed'::character varying)::text, ('expired'::character varying)::text]))),
    CONSTRAINT plink_uses_cap CHECK (((max_uses IS NULL) OR (uses_count <= max_uses)))
);


--
-- Name: payment_links_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.payment_links_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: payment_links_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.payment_links_id_seq OWNED BY public.payment_links.id;


--
-- Name: payment_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.payment_requests (
    id bigint NOT NULL,
    token character varying NOT NULL,
    mode character varying NOT NULL,
    requester_id bigint NOT NULL,
    payer_id bigint,
    amount_minor bigint NOT NULL,
    note character varying,
    status character varying DEFAULT 'open'::character varying NOT NULL,
    transfer_id bigint,
    expires_at timestamp(6) without time zone NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    split_bill_id bigint,
    CONSTRAINT preq_positive CHECK ((amount_minor > 0))
);


--
-- Name: payment_requests_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.payment_requests_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: payment_requests_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.payment_requests_id_seq OWNED BY public.payment_requests.id;


--
-- Name: plans; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.plans (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    name character varying NOT NULL,
    amount_minor bigint NOT NULL,
    "interval" character varying DEFAULT 'month'::character varying NOT NULL,
    interval_count integer DEFAULT 1 NOT NULL,
    trial_days integer DEFAULT 0 NOT NULL,
    active boolean DEFAULT true NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT plan_amount_min CHECK ((amount_minor >= 100)),
    CONSTRAINT plan_interval_valid CHECK ((("interval")::text = ANY (ARRAY[('day'::character varying)::text, ('week'::character varying)::text, ('month'::character varying)::text, ('year'::character varying)::text])))
);


--
-- Name: plans_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.plans_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: plans_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.plans_id_seq OWNED BY public.plans.id;


--
-- Name: postings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.postings (
    id bigint NOT NULL,
    journal_entry_id bigint NOT NULL,
    account_id bigint NOT NULL,
    direction character varying NOT NULL,
    amount_minor bigint NOT NULL,
    currency character varying DEFAULT 'PKR'::character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    txid xid8 DEFAULT pg_current_xact_id() NOT NULL,
    CONSTRAINT postings_direction_valid CHECK (((direction)::text = ANY (ARRAY[('debit'::character varying)::text, ('credit'::character varying)::text]))),
    CONSTRAINT postings_positive CHECK ((amount_minor > 0))
);


--
-- Name: postings_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.postings_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: postings_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.postings_id_seq OWNED BY public.postings.id;


--
-- Name: pots; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pots (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    mode character varying NOT NULL,
    name character varying NOT NULL,
    goal_minor bigint,
    locked_until date,
    round_up boolean DEFAULT false NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: pots_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.pots_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: pots_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.pots_id_seq OWNED BY public.pots.id;


--
-- Name: reconciliation_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.reconciliation_runs (
    id bigint NOT NULL,
    mode character varying NOT NULL,
    bank_count integer NOT NULL,
    ledger_count integer NOT NULL,
    matched integer NOT NULL,
    mismatches jsonb DEFAULT '[]'::jsonb NOT NULL,
    status character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: reconciliation_runs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.reconciliation_runs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: reconciliation_runs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.reconciliation_runs_id_seq OWNED BY public.reconciliation_runs.id;


--
-- Name: refunds; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.refunds (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    payment_intent_id bigint NOT NULL,
    amount_minor bigint NOT NULL,
    status character varying NOT NULL,
    journal_entry_id bigint,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    reason character varying DEFAULT 'requested_by_customer'::character varying NOT NULL,
    note character varying
);


--
-- Name: refunds_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.refunds_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: refunds_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.refunds_id_seq OWNED BY public.refunds.id;


--
-- Name: risk_alerts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.risk_alerts (
    id bigint NOT NULL,
    user_id bigint,
    rule character varying NOT NULL,
    severity character varying NOT NULL,
    decision character varying NOT NULL,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    status character varying DEFAULT 'open'::character varying NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    risk_case_id bigint,
    merchant_id bigint
);


--
-- Name: risk_alerts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.risk_alerts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: risk_alerts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.risk_alerts_id_seq OWNED BY public.risk_alerts.id;


--
-- Name: risk_cases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.risk_cases (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint,
    merchant_id bigint,
    assigned_to_id bigint,
    title character varying NOT NULL,
    severity character varying DEFAULT 'medium'::character varying NOT NULL,
    status character varying DEFAULT 'open'::character varying NOT NULL,
    str_reference character varying,
    notes jsonb DEFAULT '[]'::jsonb NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT risk_case_status_valid CHECK (((status)::text = ANY (ARRAY[('open'::character varying)::text, ('frozen'::character varying)::text, ('released'::character varying)::text, ('str_filed'::character varying)::text, ('closed'::character varying)::text])))
);


--
-- Name: risk_cases_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.risk_cases_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: risk_cases_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.risk_cases_id_seq OWNED BY public.risk_cases.id;


--
-- Name: scheduled_transfer_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scheduled_transfer_runs (
    id bigint NOT NULL,
    scheduled_transfer_id bigint NOT NULL,
    run_on date NOT NULL,
    status character varying NOT NULL,
    result_ref character varying,
    error character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: scheduled_transfer_runs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.scheduled_transfer_runs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: scheduled_transfer_runs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.scheduled_transfer_runs_id_seq OWNED BY public.scheduled_transfer_runs.id;


--
-- Name: scheduled_transfers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scheduled_transfers (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    user_id bigint NOT NULL,
    beneficiary_id bigint,
    recipient_id bigint,
    mode character varying NOT NULL,
    amount_minor bigint NOT NULL,
    frequency character varying DEFAULT 'once'::character varying NOT NULL,
    next_run_on date NOT NULL,
    end_on date,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    runs_count integer DEFAULT 0 NOT NULL,
    last_error character varying,
    note character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT so_amount_min CHECK ((amount_minor >= 100)),
    CONSTRAINT so_frequency_valid CHECK (((frequency)::text = ANY (ARRAY[('once'::character varying)::text, ('daily'::character varying)::text, ('weekly'::character varying)::text, ('monthly'::character varying)::text]))),
    CONSTRAINT so_one_target CHECK (((beneficiary_id IS NULL) <> (recipient_id IS NULL)))
);


--
-- Name: scheduled_transfers_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.scheduled_transfers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: scheduled_transfers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.scheduled_transfers_id_seq OWNED BY public.scheduled_transfers.id;


--
-- Name: schema_migrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.schema_migrations (
    version character varying NOT NULL
);


--
-- Name: screening_results; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.screening_results (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    context character varying NOT NULL,
    decision character varying NOT NULL,
    score_milli integer DEFAULT 0 NOT NULL,
    list_version character varying NOT NULL,
    list_name character varying,
    entry_uid character varying,
    pep boolean DEFAULT false NOT NULL,
    query_name text,
    query_digest character varying,
    user_id bigint,
    merchant_id bigint,
    subject_type character varying,
    subject_id bigint,
    risk_alert_id bigint,
    created_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT screening_results_context_valid CHECK (((context)::text = ANY (ARRAY[('registration'::character varying)::text, ('kyc'::character varying)::text, ('beneficiary'::character varying)::text, ('merchant'::character varying)::text, ('connected_account'::character varying)::text, ('rescreen'::character varying)::text, ('rescreen_run'::character varying)::text]))),
    CONSTRAINT screening_results_decision_valid CHECK (((decision)::text = ANY (ARRAY[('clear'::character varying)::text, ('review'::character varying)::text, ('block'::character varying)::text])))
);


--
-- Name: screening_results_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.screening_results_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: screening_results_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.screening_results_id_seq OWNED BY public.screening_results.id;


--
-- Name: sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sessions (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    ip_address character varying,
    user_agent character varying,
    second_factor_passed boolean DEFAULT false NOT NULL,
    last_seen_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    device_id bigint,
    auth_method character varying DEFAULT 'password'::character varying NOT NULL,
    new_device boolean DEFAULT false NOT NULL,
    step_up_digest character varying,
    step_up_expires_at timestamp(6) without time zone,
    step_up_challenge character varying,
    bot_risk integer DEFAULT 0 NOT NULL
);


--
-- Name: sessions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.sessions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: sessions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.sessions_id_seq OWNED BY public.sessions.id;


--
-- Name: settlement_batches; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.settlement_batches (
    id bigint NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    business_date date NOT NULL,
    net_minor bigint NOT NULL,
    payments_count integer DEFAULT 0 NOT NULL,
    status character varying NOT NULL,
    bank_transfer_id bigint,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: settlement_batches_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.settlement_batches_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: settlement_batches_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.settlement_batches_id_seq OWNED BY public.settlement_batches.id;


--
-- Name: split_bills; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.split_bills (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    creator_id bigint NOT NULL,
    mode character varying NOT NULL,
    total_minor bigint NOT NULL,
    note character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: split_bills_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.split_bills_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: split_bills_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.split_bills_id_seq OWNED BY public.split_bills.id;


--
-- Name: subscriptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.subscriptions (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    merchant_id bigint NOT NULL,
    plan_id bigint NOT NULL,
    user_id bigint NOT NULL,
    mandate_id bigint NOT NULL,
    test_clock_id bigint,
    mode character varying NOT NULL,
    status character varying DEFAULT 'active'::character varying NOT NULL,
    current_period_start timestamp(6) without time zone NOT NULL,
    current_period_end timestamp(6) without time zone NOT NULL,
    trial_end timestamp(6) without time zone,
    cancel_at_period_end boolean DEFAULT false NOT NULL,
    canceled_at timestamp(6) without time zone,
    paused_at timestamp(6) without time zone,
    failed_attempts integer DEFAULT 0 NOT NULL,
    next_retry_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT sub_status_valid CHECK (((status)::text = ANY (ARRAY[('trialing'::character varying)::text, ('active'::character varying)::text, ('past_due'::character varying)::text, ('paused'::character varying)::text, ('canceled'::character varying)::text, ('unpaid'::character varying)::text])))
);


--
-- Name: subscriptions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.subscriptions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: subscriptions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.subscriptions_id_seq OWNED BY public.subscriptions.id;


--
-- Name: test_clocks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.test_clocks (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    merchant_id bigint NOT NULL,
    name character varying,
    frozen_time timestamp(6) without time zone NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: test_clocks_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.test_clocks_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: test_clocks_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.test_clocks_id_seq OWNED BY public.test_clocks.id;


--
-- Name: transfers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.transfers (
    id bigint NOT NULL,
    public_id character varying NOT NULL,
    mode character varying DEFAULT 'live'::character varying NOT NULL,
    sender_id bigint NOT NULL,
    recipient_id bigint NOT NULL,
    amount_minor bigint NOT NULL,
    currency character varying DEFAULT 'PKR'::character varying NOT NULL,
    status character varying NOT NULL,
    note character varying,
    failure_reason character varying,
    journal_entry_id bigint,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    CONSTRAINT transfers_positive CHECK ((amount_minor > 0))
);


--
-- Name: transfers_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.transfers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: transfers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.transfers_id_seq OWNED BY public.transfers.id;


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    id bigint NOT NULL,
    email_address public.citext NOT NULL,
    password_digest character varying NOT NULL,
    full_name character varying NOT NULL,
    phone character varying,
    role character varying DEFAULT 'customer'::character varying NOT NULL,
    kyc_tier integer DEFAULT 1 NOT NULL,
    cnic text,
    totp_secret text,
    totp_enabled boolean DEFAULT false NOT NULL,
    last_totp_step bigint,
    failed_logins integer DEFAULT 0 NOT NULL,
    locked_until timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    handle public.citext,
    webauthn_id character varying,
    frozen_at timestamp(6) without time zone,
    frozen_reason character varying,
    pii_key_wrapped text,
    closed_at timestamp(6) without time zone,
    pii_shred_after timestamp(6) without time zone,
    pii_shredded_at timestamp(6) without time zone,
    CONSTRAINT users_kyc_tier_valid CHECK (((kyc_tier >= 0) AND (kyc_tier <= 2))),
    CONSTRAINT users_role_valid CHECK (((role)::text = ANY (ARRAY[('customer'::character varying)::text, ('merchant'::character varying)::text, ('ops'::character varying)::text])))
);


--
-- Name: users_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.users_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: users_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.users_id_seq OWNED BY public.users.id;


--
-- Name: webauthn_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.webauthn_credentials (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    external_id character varying NOT NULL,
    public_key text NOT NULL,
    sign_count bigint DEFAULT 0 NOT NULL,
    nickname character varying NOT NULL,
    aaguid character varying,
    transports jsonb DEFAULT '[]'::jsonb NOT NULL,
    backup_eligible boolean DEFAULT false NOT NULL,
    last_used_at timestamp(6) without time zone,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL
);


--
-- Name: webauthn_credentials_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.webauthn_credentials_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: webauthn_credentials_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.webauthn_credentials_id_seq OWNED BY public.webauthn_credentials.id;


--
-- Name: webhook_deliveries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.webhook_deliveries (
    id bigint NOT NULL,
    event_id bigint NOT NULL,
    webhook_endpoint_id bigint NOT NULL,
    status character varying DEFAULT 'pending'::character varying NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp(6) without time zone,
    response_code integer,
    last_error character varying,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    locked_until timestamp(6) without time zone,
    ordering_key character varying
);


--
-- Name: webhook_deliveries_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.webhook_deliveries_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: webhook_deliveries_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.webhook_deliveries_id_seq OWNED BY public.webhook_deliveries.id;


--
-- Name: webhook_endpoints; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.webhook_endpoints (
    id bigint NOT NULL,
    merchant_id bigint NOT NULL,
    mode character varying NOT NULL,
    url character varying NOT NULL,
    secret text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp(6) without time zone NOT NULL,
    updated_at timestamp(6) without time zone NOT NULL,
    previous_secret text,
    previous_secret_expires_at timestamp(6) without time zone,
    disabled_reason character varying,
    archived_at timestamp(6) without time zone
);


--
-- Name: webhook_endpoints_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.webhook_endpoints_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: webhook_endpoints_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.webhook_endpoints_id_seq OWNED BY public.webhook_endpoints.id;


--
-- Name: accounts id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.accounts ALTER COLUMN id SET DEFAULT nextval('public.accounts_id_seq'::regclass);


--
-- Name: api_keys id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys ALTER COLUMN id SET DEFAULT nextval('public.api_keys_id_seq'::regclass);


--
-- Name: audit_logs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_logs ALTER COLUMN id SET DEFAULT nextval('public.audit_logs_id_seq'::regclass);


--
-- Name: balance_checkpoints id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.balance_checkpoints ALTER COLUMN id SET DEFAULT nextval('public.balance_checkpoints_id_seq'::regclass);


--
-- Name: bank_transfers id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bank_transfers ALTER COLUMN id SET DEFAULT nextval('public.bank_transfers_id_seq'::regclass);


--
-- Name: beneficiaries id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.beneficiaries ALTER COLUMN id SET DEFAULT nextval('public.beneficiaries_id_seq'::regclass);


--
-- Name: bill_payments id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bill_payments ALTER COLUMN id SET DEFAULT nextval('public.bill_payments_id_seq'::regclass);


--
-- Name: bot_nonces id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bot_nonces ALTER COLUMN id SET DEFAULT nextval('public.bot_nonces_id_seq'::regclass);


--
-- Name: budgets id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.budgets ALTER COLUMN id SET DEFAULT nextval('public.budgets_id_seq'::regclass);


--
-- Name: canary_accounts id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.canary_accounts ALTER COLUMN id SET DEFAULT nextval('public.canary_accounts_id_seq'::regclass);


--
-- Name: canary_hits id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.canary_hits ALTER COLUMN id SET DEFAULT nextval('public.canary_hits_id_seq'::regclass);


--
-- Name: card_authorizations id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_authorizations ALTER COLUMN id SET DEFAULT nextval('public.card_authorizations_id_seq'::regclass);


--
-- Name: card_challenges id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_challenges ALTER COLUMN id SET DEFAULT nextval('public.card_challenges_id_seq'::regclass);


--
-- Name: cards id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cards ALTER COLUMN id SET DEFAULT nextval('public.cards_id_seq'::regclass);


--
-- Name: chain_anchors id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_anchors ALTER COLUMN id SET DEFAULT nextval('public.chain_anchors_id_seq'::regclass);


--
-- Name: chain_blocks id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_blocks ALTER COLUMN id SET DEFAULT nextval('public.chain_blocks_id_seq'::regclass);


--
-- Name: chain_contracts id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_contracts ALTER COLUMN id SET DEFAULT nextval('public.chain_contracts_id_seq'::regclass);


--
-- Name: chain_settlements id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_settlements ALTER COLUMN id SET DEFAULT nextval('public.chain_settlements_id_seq'::regclass);


--
-- Name: chain_txs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_txs ALTER COLUMN id SET DEFAULT nextval('public.chain_txs_id_seq'::regclass);


--
-- Name: connect_transfers id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.connect_transfers ALTER COLUMN id SET DEFAULT nextval('public.connect_transfers_id_seq'::regclass);


--
-- Name: credit_lines id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credit_lines ALTER COLUMN id SET DEFAULT nextval('public.credit_lines_id_seq'::regclass);


--
-- Name: csp_reports id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.csp_reports ALTER COLUMN id SET DEFAULT nextval('public.csp_reports_id_seq'::regclass);


--
-- Name: devices id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices ALTER COLUMN id SET DEFAULT nextval('public.devices_id_seq'::regclass);


--
-- Name: disputes id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.disputes ALTER COLUMN id SET DEFAULT nextval('public.disputes_id_seq'::regclass);


--
-- Name: events id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events ALTER COLUMN id SET DEFAULT nextval('public.events_id_seq'::regclass);


--
-- Name: flow_stats id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.flow_stats ALTER COLUMN id SET DEFAULT nextval('public.flow_stats_id_seq'::regclass);


--
-- Name: fx_quotes id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fx_quotes ALTER COLUMN id SET DEFAULT nextval('public.fx_quotes_id_seq'::regclass);


--
-- Name: honeytokens id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.honeytokens ALTER COLUMN id SET DEFAULT nextval('public.honeytokens_id_seq'::regclass);


--
-- Name: idempotency_keys id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idempotency_keys ALTER COLUMN id SET DEFAULT nextval('public.idempotency_keys_id_seq'::regclass);


--
-- Name: inbound_webhooks id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inbound_webhooks ALTER COLUMN id SET DEFAULT nextval('public.inbound_webhooks_id_seq'::regclass);


--
-- Name: invoices id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invoices ALTER COLUMN id SET DEFAULT nextval('public.invoices_id_seq'::regclass);


--
-- Name: journal_entries id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.journal_entries ALTER COLUMN id SET DEFAULT nextval('public.journal_entries_id_seq'::regclass);


--
-- Name: kyc_applications id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kyc_applications ALTER COLUMN id SET DEFAULT nextval('public.kyc_applications_id_seq'::regclass);


--
-- Name: ledger_audit_records id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_audit_records ALTER COLUMN id SET DEFAULT nextval('public.ledger_audit_records_id_seq'::regclass);


--
-- Name: ledger_audit_seals id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_audit_seals ALTER COLUMN id SET DEFAULT nextval('public.ledger_audit_seals_id_seq'::regclass);


--
-- Name: ledger_blocks id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_blocks ALTER COLUMN id SET DEFAULT nextval('public.ledger_blocks_id_seq'::regclass);


--
-- Name: mandates id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mandates ALTER COLUMN id SET DEFAULT nextval('public.mandates_id_seq'::regclass);


--
-- Name: merchant_breakers id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchant_breakers ALTER COLUMN id SET DEFAULT nextval('public.merchant_breakers_id_seq'::regclass);


--
-- Name: merchants id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchants ALTER COLUMN id SET DEFAULT nextval('public.merchants_id_seq'::regclass);


--
-- Name: mobile_devices id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_devices ALTER COLUMN id SET DEFAULT nextval('public.mobile_devices_id_seq'::regclass);


--
-- Name: mobile_enrollments id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_enrollments ALTER COLUMN id SET DEFAULT nextval('public.mobile_enrollments_id_seq'::regclass);


--
-- Name: mobile_push_messages id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_push_messages ALTER COLUMN id SET DEFAULT nextval('public.mobile_push_messages_id_seq'::regclass);


--
-- Name: mobile_refresh_tokens id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_refresh_tokens ALTER COLUMN id SET DEFAULT nextval('public.mobile_refresh_tokens_id_seq'::regclass);


--
-- Name: money_out_freezes id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.money_out_freezes ALTER COLUMN id SET DEFAULT nextval('public.money_out_freezes_id_seq'::regclass);


--
-- Name: notifications id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notifications ALTER COLUMN id SET DEFAULT nextval('public.notifications_id_seq'::regclass);


--
-- Name: ops_approvals id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ops_approvals ALTER COLUMN id SET DEFAULT nextval('public.ops_approvals_id_seq'::regclass);


--
-- Name: payment_intents id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents ALTER COLUMN id SET DEFAULT nextval('public.payment_intents_id_seq'::regclass);


--
-- Name: payment_links id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_links ALTER COLUMN id SET DEFAULT nextval('public.payment_links_id_seq'::regclass);


--
-- Name: payment_requests id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_requests ALTER COLUMN id SET DEFAULT nextval('public.payment_requests_id_seq'::regclass);


--
-- Name: plans id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.plans ALTER COLUMN id SET DEFAULT nextval('public.plans_id_seq'::regclass);


--
-- Name: postings id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.postings ALTER COLUMN id SET DEFAULT nextval('public.postings_id_seq'::regclass);


--
-- Name: pots id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pots ALTER COLUMN id SET DEFAULT nextval('public.pots_id_seq'::regclass);


--
-- Name: reconciliation_runs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.reconciliation_runs ALTER COLUMN id SET DEFAULT nextval('public.reconciliation_runs_id_seq'::regclass);


--
-- Name: refunds id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refunds ALTER COLUMN id SET DEFAULT nextval('public.refunds_id_seq'::regclass);


--
-- Name: risk_alerts id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_alerts ALTER COLUMN id SET DEFAULT nextval('public.risk_alerts_id_seq'::regclass);


--
-- Name: risk_cases id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_cases ALTER COLUMN id SET DEFAULT nextval('public.risk_cases_id_seq'::regclass);


--
-- Name: scheduled_transfer_runs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfer_runs ALTER COLUMN id SET DEFAULT nextval('public.scheduled_transfer_runs_id_seq'::regclass);


--
-- Name: scheduled_transfers id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfers ALTER COLUMN id SET DEFAULT nextval('public.scheduled_transfers_id_seq'::regclass);


--
-- Name: screening_results id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.screening_results ALTER COLUMN id SET DEFAULT nextval('public.screening_results_id_seq'::regclass);


--
-- Name: sessions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions ALTER COLUMN id SET DEFAULT nextval('public.sessions_id_seq'::regclass);


--
-- Name: settlement_batches id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settlement_batches ALTER COLUMN id SET DEFAULT nextval('public.settlement_batches_id_seq'::regclass);


--
-- Name: split_bills id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.split_bills ALTER COLUMN id SET DEFAULT nextval('public.split_bills_id_seq'::regclass);


--
-- Name: subscriptions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions ALTER COLUMN id SET DEFAULT nextval('public.subscriptions_id_seq'::regclass);


--
-- Name: test_clocks id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.test_clocks ALTER COLUMN id SET DEFAULT nextval('public.test_clocks_id_seq'::regclass);


--
-- Name: transfers id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.transfers ALTER COLUMN id SET DEFAULT nextval('public.transfers_id_seq'::regclass);


--
-- Name: users id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users ALTER COLUMN id SET DEFAULT nextval('public.users_id_seq'::regclass);


--
-- Name: webauthn_credentials id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_credentials ALTER COLUMN id SET DEFAULT nextval('public.webauthn_credentials_id_seq'::regclass);


--
-- Name: webhook_deliveries id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhook_deliveries ALTER COLUMN id SET DEFAULT nextval('public.webhook_deliveries_id_seq'::regclass);


--
-- Name: webhook_endpoints id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhook_endpoints ALTER COLUMN id SET DEFAULT nextval('public.webhook_endpoints_id_seq'::regclass);


--
-- Name: accounts accounts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_pkey PRIMARY KEY (id);


--
-- Name: api_keys api_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_pkey PRIMARY KEY (id);


--
-- Name: ar_internal_metadata ar_internal_metadata_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ar_internal_metadata
    ADD CONSTRAINT ar_internal_metadata_pkey PRIMARY KEY (key);


--
-- Name: audit_logs audit_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_pkey PRIMARY KEY (id);


--
-- Name: balance_checkpoints balance_checkpoints_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.balance_checkpoints
    ADD CONSTRAINT balance_checkpoints_pkey PRIMARY KEY (id);


--
-- Name: bank_transfers bank_transfers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bank_transfers
    ADD CONSTRAINT bank_transfers_pkey PRIMARY KEY (id);


--
-- Name: beneficiaries beneficiaries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.beneficiaries
    ADD CONSTRAINT beneficiaries_pkey PRIMARY KEY (id);


--
-- Name: bill_payments bill_payments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bill_payments
    ADD CONSTRAINT bill_payments_pkey PRIMARY KEY (id);


--
-- Name: bot_nonces bot_nonces_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bot_nonces
    ADD CONSTRAINT bot_nonces_pkey PRIMARY KEY (id);


--
-- Name: budgets budgets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.budgets
    ADD CONSTRAINT budgets_pkey PRIMARY KEY (id);


--
-- Name: canary_accounts canary_accounts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.canary_accounts
    ADD CONSTRAINT canary_accounts_pkey PRIMARY KEY (id);


--
-- Name: canary_hits canary_hits_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.canary_hits
    ADD CONSTRAINT canary_hits_pkey PRIMARY KEY (id);


--
-- Name: card_authorizations card_authorizations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_authorizations
    ADD CONSTRAINT card_authorizations_pkey PRIMARY KEY (id);


--
-- Name: card_challenges card_challenges_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_challenges
    ADD CONSTRAINT card_challenges_pkey PRIMARY KEY (id);


--
-- Name: cards cards_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cards
    ADD CONSTRAINT cards_pkey PRIMARY KEY (id);


--
-- Name: chain_anchors chain_anchors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_anchors
    ADD CONSTRAINT chain_anchors_pkey PRIMARY KEY (id);


--
-- Name: chain_blocks chain_blocks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_blocks
    ADD CONSTRAINT chain_blocks_pkey PRIMARY KEY (id);


--
-- Name: chain_contracts chain_contracts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_contracts
    ADD CONSTRAINT chain_contracts_pkey PRIMARY KEY (id);


--
-- Name: chain_settlements chain_settlements_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_settlements
    ADD CONSTRAINT chain_settlements_pkey PRIMARY KEY (id);


--
-- Name: chain_txs chain_txs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_txs
    ADD CONSTRAINT chain_txs_pkey PRIMARY KEY (id);


--
-- Name: connect_transfers connect_transfers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.connect_transfers
    ADD CONSTRAINT connect_transfers_pkey PRIMARY KEY (id);


--
-- Name: credit_lines credit_lines_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credit_lines
    ADD CONSTRAINT credit_lines_pkey PRIMARY KEY (id);


--
-- Name: csp_reports csp_reports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.csp_reports
    ADD CONSTRAINT csp_reports_pkey PRIMARY KEY (id);


--
-- Name: devices devices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_pkey PRIMARY KEY (id);


--
-- Name: disputes disputes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.disputes
    ADD CONSTRAINT disputes_pkey PRIMARY KEY (id);


--
-- Name: events events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (id);


--
-- Name: flow_cursors flow_cursors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.flow_cursors
    ADD CONSTRAINT flow_cursors_pkey PRIMARY KEY (name);


--
-- Name: flow_stats flow_stats_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.flow_stats
    ADD CONSTRAINT flow_stats_pkey PRIMARY KEY (id);


--
-- Name: fx_quotes fx_quotes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fx_quotes
    ADD CONSTRAINT fx_quotes_pkey PRIMARY KEY (id);


--
-- Name: honeytokens honeytokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.honeytokens
    ADD CONSTRAINT honeytokens_pkey PRIMARY KEY (id);


--
-- Name: idempotency_keys idempotency_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idempotency_keys
    ADD CONSTRAINT idempotency_keys_pkey PRIMARY KEY (id);


--
-- Name: inbound_webhooks inbound_webhooks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inbound_webhooks
    ADD CONSTRAINT inbound_webhooks_pkey PRIMARY KEY (id);


--
-- Name: invoices invoices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT invoices_pkey PRIMARY KEY (id);


--
-- Name: journal_entries journal_entries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.journal_entries
    ADD CONSTRAINT journal_entries_pkey PRIMARY KEY (id);


--
-- Name: kyc_applications kyc_applications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kyc_applications
    ADD CONSTRAINT kyc_applications_pkey PRIMARY KEY (id);


--
-- Name: ledger_audit_records ledger_audit_records_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_audit_records
    ADD CONSTRAINT ledger_audit_records_pkey PRIMARY KEY (id);


--
-- Name: ledger_audit_seals ledger_audit_seals_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_audit_seals
    ADD CONSTRAINT ledger_audit_seals_pkey PRIMARY KEY (id);


--
-- Name: ledger_blocks ledger_blocks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_blocks
    ADD CONSTRAINT ledger_blocks_pkey PRIMARY KEY (id);


--
-- Name: ledger_monitor_states ledger_monitor_states_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_monitor_states
    ADD CONSTRAINT ledger_monitor_states_pkey PRIMARY KEY (mode);


--
-- Name: mandates mandates_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mandates
    ADD CONSTRAINT mandates_pkey PRIMARY KEY (id);


--
-- Name: merchant_breakers merchant_breakers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchant_breakers
    ADD CONSTRAINT merchant_breakers_pkey PRIMARY KEY (id);


--
-- Name: merchants merchants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchants
    ADD CONSTRAINT merchants_pkey PRIMARY KEY (id);


--
-- Name: mobile_devices mobile_devices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_devices
    ADD CONSTRAINT mobile_devices_pkey PRIMARY KEY (id);


--
-- Name: mobile_enrollments mobile_enrollments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_enrollments
    ADD CONSTRAINT mobile_enrollments_pkey PRIMARY KEY (id);


--
-- Name: mobile_nonces mobile_nonces_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_nonces
    ADD CONSTRAINT mobile_nonces_pkey PRIMARY KEY (mobile_device_id, nonce);


--
-- Name: mobile_push_cursors mobile_push_cursors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_push_cursors
    ADD CONSTRAINT mobile_push_cursors_pkey PRIMARY KEY (name);


--
-- Name: mobile_push_messages mobile_push_messages_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_push_messages
    ADD CONSTRAINT mobile_push_messages_pkey PRIMARY KEY (id);


--
-- Name: mobile_refresh_tokens mobile_refresh_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_refresh_tokens
    ADD CONSTRAINT mobile_refresh_tokens_pkey PRIMARY KEY (id);


--
-- Name: money_out_freezes money_out_freezes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.money_out_freezes
    ADD CONSTRAINT money_out_freezes_pkey PRIMARY KEY (id);


--
-- Name: notifications notifications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT notifications_pkey PRIMARY KEY (id);


--
-- Name: ops_approvals ops_approvals_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ops_approvals
    ADD CONSTRAINT ops_approvals_pkey PRIMARY KEY (id);


--
-- Name: payment_intents payment_intents_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT payment_intents_pkey PRIMARY KEY (id);


--
-- Name: payment_links payment_links_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_links
    ADD CONSTRAINT payment_links_pkey PRIMARY KEY (id);


--
-- Name: payment_requests payment_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_requests
    ADD CONSTRAINT payment_requests_pkey PRIMARY KEY (id);


--
-- Name: plans plans_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.plans
    ADD CONSTRAINT plans_pkey PRIMARY KEY (id);


--
-- Name: postings postings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.postings
    ADD CONSTRAINT postings_pkey PRIMARY KEY (id);


--
-- Name: pots pots_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pots
    ADD CONSTRAINT pots_pkey PRIMARY KEY (id);


--
-- Name: reconciliation_runs reconciliation_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.reconciliation_runs
    ADD CONSTRAINT reconciliation_runs_pkey PRIMARY KEY (id);


--
-- Name: refunds refunds_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refunds
    ADD CONSTRAINT refunds_pkey PRIMARY KEY (id);


--
-- Name: risk_alerts risk_alerts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_alerts
    ADD CONSTRAINT risk_alerts_pkey PRIMARY KEY (id);


--
-- Name: risk_cases risk_cases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_cases
    ADD CONSTRAINT risk_cases_pkey PRIMARY KEY (id);


--
-- Name: scheduled_transfer_runs scheduled_transfer_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfer_runs
    ADD CONSTRAINT scheduled_transfer_runs_pkey PRIMARY KEY (id);


--
-- Name: scheduled_transfers scheduled_transfers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfers
    ADD CONSTRAINT scheduled_transfers_pkey PRIMARY KEY (id);


--
-- Name: schema_migrations schema_migrations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (version);


--
-- Name: screening_results screening_results_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.screening_results
    ADD CONSTRAINT screening_results_pkey PRIMARY KEY (id);


--
-- Name: sessions sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (id);


--
-- Name: settlement_batches settlement_batches_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settlement_batches
    ADD CONSTRAINT settlement_batches_pkey PRIMARY KEY (id);


--
-- Name: split_bills split_bills_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.split_bills
    ADD CONSTRAINT split_bills_pkey PRIMARY KEY (id);


--
-- Name: subscriptions subscriptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT subscriptions_pkey PRIMARY KEY (id);


--
-- Name: test_clocks test_clocks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.test_clocks
    ADD CONSTRAINT test_clocks_pkey PRIMARY KEY (id);


--
-- Name: transfers transfers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.transfers
    ADD CONSTRAINT transfers_pkey PRIMARY KEY (id);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
-- Name: webauthn_credentials webauthn_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_pkey PRIMARY KEY (id);


--
-- Name: webhook_deliveries webhook_deliveries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_pkey PRIMARY KEY (id);


--
-- Name: webhook_endpoints webhook_endpoints_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhook_endpoints
    ADD CONSTRAINT webhook_endpoints_pkey PRIMARY KEY (id);


--
-- Name: idx_on_merchant_id_mode_business_date_5ec618dc8c; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_on_merchant_id_mode_business_date_5ec618dc8c ON public.settlement_batches USING btree (merchant_id, mode, business_date);


--
-- Name: index_accounts_on_code; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_accounts_on_code ON public.accounts USING btree (code);


--
-- Name: index_accounts_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_accounts_on_merchant_id ON public.accounts USING btree (merchant_id);


--
-- Name: index_accounts_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_accounts_on_user_id ON public.accounts USING btree (user_id);


--
-- Name: index_api_keys_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_api_keys_on_merchant_id ON public.api_keys USING btree (merchant_id);


--
-- Name: index_api_keys_on_rolled_to_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_api_keys_on_rolled_to_id ON public.api_keys USING btree (rolled_to_id);


--
-- Name: index_api_keys_on_token_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_api_keys_on_token_digest ON public.api_keys USING btree (token_digest);


--
-- Name: index_audit_logs_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_audit_logs_on_user_id ON public.audit_logs USING btree (user_id);


--
-- Name: index_balance_checkpoints_on_account_horizon; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_balance_checkpoints_on_account_horizon ON public.balance_checkpoints USING btree (account_id, txid_horizon);


--
-- Name: index_bank_transfers_on_beneficiary_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bank_transfers_on_beneficiary_id ON public.bank_transfers USING btree (beneficiary_id);


--
-- Name: index_bank_transfers_on_completion_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bank_transfers_on_completion_entry_id ON public.bank_transfers USING btree (completion_entry_id);


--
-- Name: index_bank_transfers_on_demand_recent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bank_transfers_on_demand_recent ON public.bank_transfers USING btree (created_at) WHERE on_demand;


--
-- Name: index_bank_transfers_on_external_ref; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_bank_transfers_on_external_ref ON public.bank_transfers USING btree (external_ref);


--
-- Name: index_bank_transfers_on_journal_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bank_transfers_on_journal_entry_id ON public.bank_transfers USING btree (journal_entry_id);


--
-- Name: index_bank_transfers_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bank_transfers_on_merchant_id ON public.bank_transfers USING btree (merchant_id);


--
-- Name: index_bank_transfers_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_bank_transfers_on_public_id ON public.bank_transfers USING btree (public_id);


--
-- Name: index_bank_transfers_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bank_transfers_on_user_id ON public.bank_transfers USING btree (user_id);


--
-- Name: index_beneficiaries_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_beneficiaries_on_public_id ON public.beneficiaries USING btree (public_id);


--
-- Name: index_beneficiaries_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_beneficiaries_on_user_id ON public.beneficiaries USING btree (user_id);


--
-- Name: index_bill_payments_on_bank_transfer_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bill_payments_on_bank_transfer_id ON public.bill_payments USING btree (bank_transfer_id);


--
-- Name: index_bill_payments_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_bill_payments_on_public_id ON public.bill_payments USING btree (public_id);


--
-- Name: index_bill_payments_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bill_payments_on_user_id ON public.bill_payments USING btree (user_id);


--
-- Name: index_bot_nonces_on_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_bot_nonces_on_expires_at ON public.bot_nonces USING btree (expires_at);


--
-- Name: index_bot_nonces_on_scope_and_nonce; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_bot_nonces_on_scope_and_nonce ON public.bot_nonces USING btree (scope, nonce);


--
-- Name: index_budgets_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_budgets_on_user_id ON public.budgets USING btree (user_id);


--
-- Name: index_budgets_on_user_id_and_mode_and_category; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_budgets_on_user_id_and_mode_and_category ON public.budgets USING btree (user_id, mode, category);


--
-- Name: index_canary_accounts_on_account_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_canary_accounts_on_account_id ON public.canary_accounts USING btree (account_id);


--
-- Name: index_canary_hits_on_account_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_canary_hits_on_account_id ON public.canary_hits USING btree (account_id);


--
-- Name: index_canary_hits_on_posting_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_canary_hits_on_posting_id ON public.canary_hits USING btree (posting_id);


--
-- Name: index_canary_hits_unalerted; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_canary_hits_unalerted ON public.canary_hits USING btree (alerted_at) WHERE (alerted_at IS NULL);


--
-- Name: index_card_authorizations_on_card_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_authorizations_on_card_id ON public.card_authorizations USING btree (card_id);


--
-- Name: index_card_authorizations_on_card_id_and_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_authorizations_on_card_id_and_created_at ON public.card_authorizations USING btree (card_id, created_at);


--
-- Name: index_card_authorizations_on_final_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_authorizations_on_final_entry_id ON public.card_authorizations USING btree (final_entry_id);


--
-- Name: index_card_authorizations_on_hold_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_authorizations_on_hold_entry_id ON public.card_authorizations USING btree (hold_entry_id);


--
-- Name: index_card_authorizations_on_payment_intent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_authorizations_on_payment_intent_id ON public.card_authorizations USING btree (payment_intent_id);


--
-- Name: index_card_authorizations_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_card_authorizations_on_public_id ON public.card_authorizations USING btree (public_id);


--
-- Name: index_card_challenges_on_card_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_challenges_on_card_id ON public.card_challenges USING btree (card_id);


--
-- Name: index_card_challenges_on_payment_intent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_challenges_on_payment_intent_id ON public.card_challenges USING btree (payment_intent_id);


--
-- Name: index_card_challenges_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_card_challenges_on_public_id ON public.card_challenges USING btree (public_id);


--
-- Name: index_card_challenges_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_card_challenges_on_user_id ON public.card_challenges USING btree (user_id);


--
-- Name: index_cards_on_pan_fingerprint; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_cards_on_pan_fingerprint ON public.cards USING btree (pan_fingerprint);


--
-- Name: index_cards_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_cards_on_user_id ON public.cards USING btree (user_id);


--
-- Name: index_cards_on_user_id_and_mode; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_cards_on_user_id_and_mode ON public.cards USING btree (user_id, mode);


--
-- Name: index_chain_anchors_on_chain_id_and_mode_and_height; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_anchors_on_chain_id_and_mode_and_height ON public.chain_anchors USING btree (chain_id, mode, height);


--
-- Name: index_chain_anchors_on_chain_tx_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_anchors_on_chain_tx_id ON public.chain_anchors USING btree (chain_tx_id);


--
-- Name: index_chain_anchors_on_ledger_block_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_anchors_on_ledger_block_id ON public.chain_anchors USING btree (ledger_block_id);


--
-- Name: index_chain_anchors_open; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_anchors_open ON public.chain_anchors USING btree (mode, height) WHERE ((status)::text <> 'confirmed'::text);


--
-- Name: index_chain_blocks_on_chain_id_and_number; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_blocks_on_chain_id_and_number ON public.chain_blocks USING btree (chain_id, number);


--
-- Name: index_chain_contracts_on_chain_id_and_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_contracts_on_chain_id_and_name ON public.chain_contracts USING btree (chain_id, name);


--
-- Name: index_chain_settlements_instant_final; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_settlements_instant_final ON public.chain_settlements USING btree (chain_id, updated_at DESC) INCLUDE (finality_ms) WHERE (((status)::text = 'confirmed'::text) AND ((kind)::text = 'instant'::text));


--
-- Name: index_chain_settlements_not_confirmed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_settlements_not_confirmed ON public.chain_settlements USING btree (chain_id, status) WHERE ((status)::text <> 'confirmed'::text);


--
-- Name: index_chain_settlements_on_chain_id_and_mode_and_reference; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_settlements_on_chain_id_and_mode_and_reference ON public.chain_settlements USING btree (chain_id, mode, reference);


--
-- Name: index_chain_settlements_on_chain_id_and_ref_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_settlements_on_chain_id_and_ref_hash ON public.chain_settlements USING btree (chain_id, ref_hash);


--
-- Name: index_chain_settlements_on_chain_tx_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_settlements_on_chain_tx_id ON public.chain_settlements USING btree (chain_tx_id);


--
-- Name: index_chain_settlements_on_journal_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_settlements_on_journal_entry_id ON public.chain_settlements USING btree (journal_entry_id);


--
-- Name: index_chain_settlements_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_settlements_on_merchant_id ON public.chain_settlements USING btree (merchant_id);


--
-- Name: index_chain_settlements_on_payment_intent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_settlements_on_payment_intent_id ON public.chain_settlements USING btree (payment_intent_id);


--
-- Name: index_chain_settlements_queued; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_settlements_queued ON public.chain_settlements USING btree (id) WHERE ((status)::text = 'queued'::text);


--
-- Name: index_chain_txs_not_confirmed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_txs_not_confirmed ON public.chain_txs USING btree (chain_id, status) WHERE ((status)::text <> 'confirmed'::text);


--
-- Name: index_chain_txs_on_chain_id_and_block_number; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_txs_on_chain_id_and_block_number ON public.chain_txs USING btree (chain_id, block_number);


--
-- Name: index_chain_txs_on_chain_id_and_from_address_and_nonce; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_txs_on_chain_id_and_from_address_and_nonce ON public.chain_txs USING btree (chain_id, from_address, nonce);


--
-- Name: index_chain_txs_on_tx_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_chain_txs_on_tx_hash ON public.chain_txs USING btree (tx_hash);


--
-- Name: index_chain_txs_open; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_chain_txs_open ON public.chain_txs USING btree (id) WHERE ((status)::text = ANY (ARRAY[('signed'::character varying)::text, ('sent'::character varying)::text]));


--
-- Name: index_connect_transfers_on_destination_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_connect_transfers_on_destination_id ON public.connect_transfers USING btree (destination_id);


--
-- Name: index_connect_transfers_on_payment_intent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_connect_transfers_on_payment_intent_id ON public.connect_transfers USING btree (payment_intent_id);


--
-- Name: index_connect_transfers_on_platform_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_connect_transfers_on_platform_id ON public.connect_transfers USING btree (platform_id);


--
-- Name: index_connect_transfers_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_connect_transfers_on_public_id ON public.connect_transfers USING btree (public_id);


--
-- Name: index_credit_lines_on_user_id_and_mode; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_credit_lines_on_user_id_and_mode ON public.credit_lines USING btree (user_id, mode);


--
-- Name: index_csp_reports_on_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_csp_reports_on_created_at ON public.csp_reports USING btree (created_at);


--
-- Name: index_devices_on_token_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_devices_on_token_digest ON public.devices USING btree (token_digest);


--
-- Name: index_devices_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_devices_on_user_id ON public.devices USING btree (user_id);


--
-- Name: index_disputes_on_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_disputes_on_created_at ON public.disputes USING btree (created_at);


--
-- Name: index_disputes_on_customer_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_disputes_on_customer_id ON public.disputes USING btree (customer_id);


--
-- Name: index_disputes_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_disputes_on_merchant_id ON public.disputes USING btree (merchant_id);


--
-- Name: index_disputes_on_payment_intent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_disputes_on_payment_intent_id ON public.disputes USING btree (payment_intent_id);


--
-- Name: index_disputes_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_disputes_on_public_id ON public.disputes USING btree (public_id);


--
-- Name: index_disputes_one_open; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_disputes_one_open ON public.disputes USING btree (payment_intent_id) WHERE ((status)::text = ANY (ARRAY[('needs_response'::character varying)::text, ('under_review'::character varying)::text]));


--
-- Name: index_events_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_events_on_merchant_id ON public.events USING btree (merchant_id);


--
-- Name: index_events_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_events_on_public_id ON public.events USING btree (public_id);


--
-- Name: index_events_unfanned; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_events_unfanned ON public.events USING btree (id) WHERE (fanned_out_at IS NULL);


--
-- Name: index_flow_stats_on_subject_type_and_subject_id_and_metric; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_flow_stats_on_subject_type_and_subject_id_and_metric ON public.flow_stats USING btree (subject_type, subject_id, metric);


--
-- Name: index_fx_quotes_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_fx_quotes_on_public_id ON public.fx_quotes USING btree (public_id);


--
-- Name: index_fx_quotes_on_recipient_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_fx_quotes_on_recipient_id ON public.fx_quotes USING btree (recipient_id);


--
-- Name: index_fx_quotes_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_fx_quotes_on_user_id ON public.fx_quotes USING btree (user_id);


--
-- Name: index_honeytokens_on_kind_and_token_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_honeytokens_on_kind_and_token_digest ON public.honeytokens USING btree (kind, token_digest);


--
-- Name: index_honeytokens_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_honeytokens_on_user_id ON public.honeytokens USING btree (user_id);


--
-- Name: index_idempotency_keys_on_scope_and_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_idempotency_keys_on_scope_and_key ON public.idempotency_keys USING btree (scope, key);


--
-- Name: index_inbound_webhooks_on_provider_and_external_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_inbound_webhooks_on_provider_and_external_id ON public.inbound_webhooks USING btree (provider, external_id);


--
-- Name: index_inbound_webhooks_unprocessed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_inbound_webhooks_unprocessed ON public.inbound_webhooks USING btree (created_at) WHERE (processed_at IS NULL);


--
-- Name: index_invoices_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_invoices_on_merchant_id ON public.invoices USING btree (merchant_id);


--
-- Name: index_invoices_on_merchant_id_and_number; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_invoices_on_merchant_id_and_number ON public.invoices USING btree (merchant_id, number);


--
-- Name: index_invoices_on_payment_intent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_invoices_on_payment_intent_id ON public.invoices USING btree (payment_intent_id);


--
-- Name: index_invoices_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_invoices_on_public_id ON public.invoices USING btree (public_id);


--
-- Name: index_invoices_on_subscription_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_invoices_on_subscription_id ON public.invoices USING btree (subscription_id);


--
-- Name: index_invoices_on_token; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_invoices_on_token ON public.invoices USING btree (token);


--
-- Name: index_invoices_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_invoices_on_user_id ON public.invoices USING btree (user_id);


--
-- Name: index_invoices_one_per_period; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_invoices_one_per_period ON public.invoices USING btree (subscription_id, period_start) WHERE (subscription_id IS NOT NULL);


--
-- Name: index_journal_entries_on_ledger_block_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_journal_entries_on_ledger_block_id ON public.journal_entries USING btree (ledger_block_id);


--
-- Name: index_journal_entries_on_mode_and_reference; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_journal_entries_on_mode_and_reference ON public.journal_entries USING btree (mode, reference);


--
-- Name: index_journal_entries_unsealed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_journal_entries_unsealed ON public.journal_entries USING btree (mode, id) WHERE (ledger_block_id IS NULL);


--
-- Name: index_kyc_applications_on_ops_approval_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_kyc_applications_on_ops_approval_id ON public.kyc_applications USING btree (ops_approval_id);


--
-- Name: index_kyc_applications_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_kyc_applications_on_public_id ON public.kyc_applications USING btree (public_id);


--
-- Name: index_kyc_applications_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_kyc_applications_on_user_id ON public.kyc_applications USING btree (user_id);


--
-- Name: index_ledger_audit_records_on_entry; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_ledger_audit_records_on_entry ON public.ledger_audit_records USING btree (journal_entry_id);


--
-- Name: index_ledger_audit_records_on_mode_txid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_ledger_audit_records_on_mode_txid ON public.ledger_audit_records USING btree (mode, txid);


--
-- Name: index_ledger_audit_seals_on_mode_seq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_ledger_audit_seals_on_mode_seq ON public.ledger_audit_seals USING btree (mode, seq);


--
-- Name: index_ledger_blocks_on_mode_and_height; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_ledger_blocks_on_mode_and_height ON public.ledger_blocks USING btree (mode, height);


--
-- Name: index_mandates_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mandates_on_merchant_id ON public.mandates USING btree (merchant_id);


--
-- Name: index_mandates_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mandates_on_public_id ON public.mandates USING btree (public_id);


--
-- Name: index_mandates_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mandates_on_user_id ON public.mandates USING btree (user_id);


--
-- Name: index_mandates_one_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mandates_one_active ON public.mandates USING btree (user_id, merchant_id, mode) WHERE ((status)::text = 'active'::text);


--
-- Name: index_merchant_breakers_not_closed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_merchant_breakers_not_closed ON public.merchant_breakers USING btree (state) WHERE ((state)::text <> 'closed'::text);


--
-- Name: index_merchant_breakers_on_merchant_mode; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_merchant_breakers_on_merchant_mode ON public.merchant_breakers USING btree (merchant_id, mode);


--
-- Name: index_merchants_on_platform_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_merchants_on_platform_id ON public.merchants USING btree (platform_id);


--
-- Name: index_merchants_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_merchants_on_public_id ON public.merchants USING btree (public_id);


--
-- Name: index_merchants_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_merchants_on_user_id ON public.merchants USING btree (user_id);


--
-- Name: index_mobile_devices_on_device_key_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mobile_devices_on_device_key_digest ON public.mobile_devices USING btree (device_key_digest);


--
-- Name: index_mobile_devices_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mobile_devices_on_public_id ON public.mobile_devices USING btree (public_id);


--
-- Name: index_mobile_devices_on_user_id_and_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mobile_devices_on_user_id_and_status ON public.mobile_devices USING btree (user_id, status);


--
-- Name: index_mobile_enrollments_on_challenge; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mobile_enrollments_on_challenge ON public.mobile_enrollments USING btree (challenge);


--
-- Name: index_mobile_enrollments_on_token_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mobile_enrollments_on_token_digest ON public.mobile_enrollments USING btree (token_digest);


--
-- Name: index_mobile_enrollments_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mobile_enrollments_on_user_id ON public.mobile_enrollments USING btree (user_id);


--
-- Name: index_mobile_nonces_on_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mobile_nonces_on_created_at ON public.mobile_nonces USING btree (created_at);


--
-- Name: index_mobile_push_messages_on_notification_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mobile_push_messages_on_notification_id ON public.mobile_push_messages USING btree (notification_id);


--
-- Name: index_mobile_push_once; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mobile_push_once ON public.mobile_push_messages USING btree (mobile_device_id, notification_id);


--
-- Name: index_mobile_push_undelivered; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mobile_push_undelivered ON public.mobile_push_messages USING btree (mobile_device_id, id) WHERE (delivered_at IS NULL);


--
-- Name: index_mobile_refresh_tokens_on_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_mobile_refresh_tokens_on_digest ON public.mobile_refresh_tokens USING btree (digest);


--
-- Name: index_mobile_refresh_tokens_on_family; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mobile_refresh_tokens_on_family ON public.mobile_refresh_tokens USING btree (family);


--
-- Name: index_mobile_refresh_tokens_on_mobile_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_mobile_refresh_tokens_on_mobile_device_id ON public.mobile_refresh_tokens USING btree (mobile_device_id);


--
-- Name: index_money_out_freezes_one_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_money_out_freezes_one_active ON public.money_out_freezes USING btree (mode) WHERE ((status)::text = 'active'::text);


--
-- Name: index_notifications_on_user_id_and_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_notifications_on_user_id_and_id ON public.notifications USING btree (user_id, id);


--
-- Name: index_notifications_unpushed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_notifications_unpushed ON public.notifications USING btree (id) WHERE (pushed_at IS NULL);


--
-- Name: index_notifications_unread; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_notifications_unread ON public.notifications USING btree (user_id) WHERE (read_at IS NULL);


--
-- Name: index_ops_approvals_on_decided_by_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_ops_approvals_on_decided_by_id ON public.ops_approvals USING btree (decided_by_id);


--
-- Name: index_ops_approvals_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_ops_approvals_on_public_id ON public.ops_approvals USING btree (public_id);


--
-- Name: index_ops_approvals_on_requested_by_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_ops_approvals_on_requested_by_id ON public.ops_approvals USING btree (requested_by_id);


--
-- Name: index_ops_approvals_on_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_ops_approvals_on_status ON public.ops_approvals USING btree (status);


--
-- Name: index_ops_approvals_one_per_held_payout; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_ops_approvals_one_per_held_payout ON public.ops_approvals USING btree (((params ->> 'bank_transfer_id'::text))) WHERE ((action)::text = 'large_payout'::text);


--
-- Name: index_ops_approvals_pending_expiry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_ops_approvals_pending_expiry ON public.ops_approvals USING btree (expires_at) WHERE ((status)::text = 'pending'::text);


--
-- Name: index_payment_intents_on_card_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_on_card_id ON public.payment_intents USING btree (card_id);


--
-- Name: index_payment_intents_on_customer_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_on_customer_id ON public.payment_intents USING btree (customer_id);


--
-- Name: index_payment_intents_on_invoice_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_on_invoice_id ON public.payment_intents USING btree (invoice_id);


--
-- Name: index_payment_intents_on_journal_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_on_journal_entry_id ON public.payment_intents USING btree (journal_entry_id);


--
-- Name: index_payment_intents_on_merchant_id_and_mode_and_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_on_merchant_id_and_mode_and_created_at ON public.payment_intents USING btree (merchant_id, mode, created_at);


--
-- Name: index_payment_intents_on_payment_link_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_on_payment_link_id ON public.payment_intents USING btree (payment_link_id);


--
-- Name: index_payment_intents_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_payment_intents_on_public_id ON public.payment_intents USING btree (public_id);


--
-- Name: index_payment_intents_on_transfer_destination_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_on_transfer_destination_id ON public.payment_intents USING btree (transfer_destination_id);


--
-- Name: index_payment_intents_settlement_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_intents_settlement_due ON public.payment_intents USING btree (id) WHERE ((settlement_state)::text = 'due'::text);


--
-- Name: index_payment_links_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_links_on_merchant_id ON public.payment_links USING btree (merchant_id);


--
-- Name: index_payment_links_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_payment_links_on_public_id ON public.payment_links USING btree (public_id);


--
-- Name: index_payment_requests_on_payer_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_requests_on_payer_id ON public.payment_requests USING btree (payer_id);


--
-- Name: index_payment_requests_on_requester_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_requests_on_requester_id ON public.payment_requests USING btree (requester_id);


--
-- Name: index_payment_requests_on_split_bill_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_requests_on_split_bill_id ON public.payment_requests USING btree (split_bill_id);


--
-- Name: index_payment_requests_on_token; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_payment_requests_on_token ON public.payment_requests USING btree (token);


--
-- Name: index_payment_requests_on_transfer_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_payment_requests_on_transfer_id ON public.payment_requests USING btree (transfer_id);


--
-- Name: index_pi_capture_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_pi_capture_due ON public.payment_intents USING btree (capture_before) WHERE ((status)::text = 'requires_capture'::text);


--
-- Name: index_plans_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_plans_on_merchant_id ON public.plans USING btree (merchant_id);


--
-- Name: index_plans_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_plans_on_public_id ON public.plans USING btree (public_id);


--
-- Name: index_postings_account_txid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_postings_account_txid ON public.postings USING btree (account_id, txid) INCLUDE (direction, amount_minor);


--
-- Name: index_postings_on_account_id_and_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_postings_on_account_id_and_id ON public.postings USING btree (account_id, id);


--
-- Name: index_postings_on_journal_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_postings_on_journal_entry_id ON public.postings USING btree (journal_entry_id);


--
-- Name: index_pots_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_pots_on_public_id ON public.pots USING btree (public_id);


--
-- Name: index_pots_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_pots_on_user_id ON public.pots USING btree (user_id);


--
-- Name: index_refunds_on_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_refunds_on_created_at ON public.refunds USING btree (created_at);


--
-- Name: index_refunds_on_journal_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_refunds_on_journal_entry_id ON public.refunds USING btree (journal_entry_id);


--
-- Name: index_refunds_on_payment_intent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_refunds_on_payment_intent_id ON public.refunds USING btree (payment_intent_id);


--
-- Name: index_refunds_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_refunds_on_public_id ON public.refunds USING btree (public_id);


--
-- Name: index_risk_alerts_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_risk_alerts_on_merchant_id ON public.risk_alerts USING btree (merchant_id);


--
-- Name: index_risk_alerts_on_risk_case_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_risk_alerts_on_risk_case_id ON public.risk_alerts USING btree (risk_case_id);


--
-- Name: index_risk_alerts_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_risk_alerts_on_user_id ON public.risk_alerts USING btree (user_id);


--
-- Name: index_risk_cases_on_assigned_to_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_risk_cases_on_assigned_to_id ON public.risk_cases USING btree (assigned_to_id);


--
-- Name: index_risk_cases_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_risk_cases_on_merchant_id ON public.risk_cases USING btree (merchant_id);


--
-- Name: index_risk_cases_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_risk_cases_on_public_id ON public.risk_cases USING btree (public_id);


--
-- Name: index_risk_cases_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_risk_cases_on_user_id ON public.risk_cases USING btree (user_id);


--
-- Name: index_scheduled_transfer_runs_on_scheduled_transfer_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_scheduled_transfer_runs_on_scheduled_transfer_id ON public.scheduled_transfer_runs USING btree (scheduled_transfer_id);


--
-- Name: index_scheduled_transfers_on_beneficiary_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_scheduled_transfers_on_beneficiary_id ON public.scheduled_transfers USING btree (beneficiary_id);


--
-- Name: index_scheduled_transfers_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_scheduled_transfers_on_public_id ON public.scheduled_transfers USING btree (public_id);


--
-- Name: index_scheduled_transfers_on_recipient_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_scheduled_transfers_on_recipient_id ON public.scheduled_transfers USING btree (recipient_id);


--
-- Name: index_scheduled_transfers_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_scheduled_transfers_on_user_id ON public.scheduled_transfers USING btree (user_id);


--
-- Name: index_screening_results_on_context_version; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_screening_results_on_context_version ON public.screening_results USING btree (context, list_version);


--
-- Name: index_screening_results_on_decision_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_screening_results_on_decision_created ON public.screening_results USING btree (decision, created_at) WHERE ((decision)::text <> 'clear'::text);


--
-- Name: index_screening_results_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_screening_results_on_merchant_id ON public.screening_results USING btree (merchant_id) WHERE (merchant_id IS NOT NULL);


--
-- Name: index_screening_results_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_screening_results_on_public_id ON public.screening_results USING btree (public_id);


--
-- Name: index_screening_results_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_screening_results_on_user_id ON public.screening_results USING btree (user_id) WHERE (user_id IS NOT NULL);


--
-- Name: index_sessions_on_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_sessions_on_device_id ON public.sessions USING btree (device_id);


--
-- Name: index_sessions_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_sessions_on_user_id ON public.sessions USING btree (user_id);


--
-- Name: index_settlement_batches_on_bank_transfer_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_settlement_batches_on_bank_transfer_id ON public.settlement_batches USING btree (bank_transfer_id);


--
-- Name: index_settlement_batches_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_settlement_batches_on_merchant_id ON public.settlement_batches USING btree (merchant_id);


--
-- Name: index_settlement_batches_paying; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_settlement_batches_paying ON public.settlement_batches USING btree (updated_at) WHERE ((status)::text = 'paying'::text);


--
-- Name: index_so_runs_once_per_day; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_so_runs_once_per_day ON public.scheduled_transfer_runs USING btree (scheduled_transfer_id, run_on);


--
-- Name: index_split_bills_on_creator_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_split_bills_on_creator_id ON public.split_bills USING btree (creator_id);


--
-- Name: index_split_bills_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_split_bills_on_public_id ON public.split_bills USING btree (public_id);


--
-- Name: index_subscriptions_on_mandate_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_subscriptions_on_mandate_id ON public.subscriptions USING btree (mandate_id);


--
-- Name: index_subscriptions_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_subscriptions_on_merchant_id ON public.subscriptions USING btree (merchant_id);


--
-- Name: index_subscriptions_on_plan_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_subscriptions_on_plan_id ON public.subscriptions USING btree (plan_id);


--
-- Name: index_subscriptions_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_subscriptions_on_public_id ON public.subscriptions USING btree (public_id);


--
-- Name: index_subscriptions_on_test_clock_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_subscriptions_on_test_clock_id ON public.subscriptions USING btree (test_clock_id);


--
-- Name: index_subscriptions_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_subscriptions_on_user_id ON public.subscriptions USING btree (user_id);


--
-- Name: index_test_clocks_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_test_clocks_on_merchant_id ON public.test_clocks USING btree (merchant_id);


--
-- Name: index_test_clocks_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_test_clocks_on_public_id ON public.test_clocks USING btree (public_id);


--
-- Name: index_transfers_created_brin; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_transfers_created_brin ON public.transfers USING brin (created_at);


--
-- Name: index_transfers_on_journal_entry_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_transfers_on_journal_entry_id ON public.transfers USING btree (journal_entry_id);


--
-- Name: index_transfers_on_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_transfers_on_public_id ON public.transfers USING btree (public_id);


--
-- Name: index_transfers_on_recipient_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_transfers_on_recipient_id ON public.transfers USING btree (recipient_id);


--
-- Name: index_transfers_recipient_recent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_transfers_recipient_recent ON public.transfers USING btree (recipient_id, created_at) INCLUDE (sender_id, status, amount_minor);


--
-- Name: index_transfers_sender_payee_completed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_transfers_sender_payee_completed ON public.transfers USING btree (sender_id, recipient_id) WHERE ((status)::text = 'completed'::text);


--
-- Name: index_transfers_sender_recent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_transfers_sender_recent ON public.transfers USING btree (sender_id, created_at) INCLUDE (status, amount_minor);


--
-- Name: index_users_on_cnic; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_users_on_cnic ON public.users USING btree (cnic);


--
-- Name: index_users_on_email_address; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_users_on_email_address ON public.users USING btree (email_address);


--
-- Name: index_users_on_handle; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_users_on_handle ON public.users USING btree (handle);


--
-- Name: index_users_on_webauthn_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_users_on_webauthn_id ON public.users USING btree (webauthn_id);


--
-- Name: index_users_pii_shred_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_users_pii_shred_due ON public.users USING btree (pii_shred_after) WHERE ((pii_shredded_at IS NULL) AND (pii_shred_after IS NOT NULL));


--
-- Name: index_webauthn_credentials_on_external_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_webauthn_credentials_on_external_id ON public.webauthn_credentials USING btree (external_id);


--
-- Name: index_webauthn_credentials_on_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_webauthn_credentials_on_user_id ON public.webauthn_credentials USING btree (user_id);


--
-- Name: index_webhook_deliveries_on_endpoint_and_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_webhook_deliveries_on_endpoint_and_id ON public.webhook_deliveries USING btree (webhook_endpoint_id, id);


--
-- Name: index_webhook_deliveries_on_event_id_and_webhook_endpoint_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX index_webhook_deliveries_on_event_id_and_webhook_endpoint_id ON public.webhook_deliveries USING btree (event_id, webhook_endpoint_id);


--
-- Name: index_webhook_deliveries_on_status_and_next_attempt_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_webhook_deliveries_on_status_and_next_attempt_at ON public.webhook_deliveries USING btree (status, next_attempt_at);


--
-- Name: index_webhook_deliveries_pending_by_object; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_webhook_deliveries_pending_by_object ON public.webhook_deliveries USING btree (webhook_endpoint_id, ordering_key, id) WHERE ((status)::text = 'pending'::text);


--
-- Name: index_webhook_deliveries_pending_head; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_webhook_deliveries_pending_head ON public.webhook_deliveries USING btree (webhook_endpoint_id, id) WHERE ((status)::text = 'pending'::text);


--
-- Name: index_webhook_endpoints_on_merchant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX index_webhook_endpoints_on_merchant_id ON public.webhook_endpoints USING btree (merchant_id);


--
-- Name: audit_logs audit_logs_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_logs_append_only BEFORE DELETE OR UPDATE ON public.audit_logs FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: balance_checkpoints balance_checkpoints_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER balance_checkpoints_append_only BEFORE DELETE OR UPDATE ON public.balance_checkpoints FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: bank_transfers bank_transfers_hold_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER bank_transfers_hold_guard BEFORE UPDATE OF status ON public.bank_transfers FOR EACH ROW WHEN ((((old.status)::text = 'awaiting_approval'::text) OR ((new.status)::text = 'awaiting_approval'::text))) EXECUTE FUNCTION public.w8_bank_transfer_hold_guard();


--
-- Name: bank_transfers bank_transfers_release_four_eyes; Type: TRIGGER; Schema: public; Owner: -
--

CREATE CONSTRAINT TRIGGER bank_transfers_release_four_eyes AFTER UPDATE ON public.bank_transfers DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN ((((old.status)::text = 'awaiting_approval'::text) AND ((new.status)::text = 'pending'::text))) EXECUTE FUNCTION public.w8_bank_transfer_release_four_eyes();


--
-- Name: canary_hits canary_hits_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER canary_hits_guard BEFORE DELETE OR UPDATE ON public.canary_hits FOR EACH ROW EXECUTE FUNCTION public.w8_canary_hits_guard();


--
-- Name: journal_entries journal_entries_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER journal_entries_append_only BEFORE DELETE OR UPDATE ON public.journal_entries FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: journal_entries journal_entries_balanced; Type: TRIGGER; Schema: public; Owner: -
--

CREATE CONSTRAINT TRIGGER journal_entries_balanced AFTER INSERT ON public.journal_entries DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.ledger_check_balanced();


--
-- Name: ledger_audit_records ledger_audit_records_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER ledger_audit_records_append_only BEFORE DELETE OR UPDATE ON public.ledger_audit_records FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: ledger_audit_seals ledger_audit_seals_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER ledger_audit_seals_append_only BEFORE DELETE OR UPDATE ON public.ledger_audit_seals FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: ledger_blocks ledger_blocks_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER ledger_blocks_append_only BEFORE DELETE OR UPDATE ON public.ledger_blocks FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: money_out_freezes money_out_freezes_four_eyes; Type: TRIGGER; Schema: public; Owner: -
--

CREATE CONSTRAINT TRIGGER money_out_freezes_four_eyes AFTER UPDATE ON public.money_out_freezes DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (((new.status)::text = 'cleared'::text)) EXECUTE FUNCTION public.w8_money_out_freeze_four_eyes();


--
-- Name: money_out_freezes money_out_freezes_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER money_out_freezes_guard BEFORE DELETE OR UPDATE ON public.money_out_freezes FOR EACH ROW EXECUTE FUNCTION public.w8_money_out_freeze_guard();


--
-- Name: postings postings_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER postings_append_only BEFORE DELETE OR UPDATE ON public.postings FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: postings postings_canary; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER postings_canary AFTER INSERT ON public.postings REFERENCING NEW TABLE AS new_postings FOR EACH STATEMENT EXECUTE FUNCTION public.w8_canary_postings();


--
-- Name: postings postings_stamp_txid; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER postings_stamp_txid BEFORE INSERT ON public.postings FOR EACH ROW EXECUTE FUNCTION public.postings_stamp_txid();


--
-- Name: screening_results screening_results_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER screening_results_append_only BEFORE DELETE OR UPDATE ON public.screening_results FOR EACH ROW EXECUTE FUNCTION public.ledger_forbid_change();


--
-- Name: balance_checkpoints balance_checkpoints_account_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.balance_checkpoints
    ADD CONSTRAINT balance_checkpoints_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- Name: chain_anchors fk_rails_007f4de83a; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_anchors
    ADD CONSTRAINT fk_rails_007f4de83a FOREIGN KEY (ledger_block_id) REFERENCES public.ledger_blocks(id);


--
-- Name: chain_settlements fk_rails_0551f131a4; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_settlements
    ADD CONSTRAINT fk_rails_0551f131a4 FOREIGN KEY (payment_intent_id) REFERENCES public.payment_intents(id);


--
-- Name: settlement_batches fk_rails_05e6e2fb62; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settlement_batches
    ADD CONSTRAINT fk_rails_05e6e2fb62 FOREIGN KEY (bank_transfer_id) REFERENCES public.bank_transfers(id);


--
-- Name: disputes fk_rails_07b8f417b6; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.disputes
    ADD CONSTRAINT fk_rails_07b8f417b6 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: refunds fk_rails_087b6e5c8b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refunds
    ADD CONSTRAINT fk_rails_087b6e5c8b FOREIGN KEY (payment_intent_id) REFERENCES public.payment_intents(id);


--
-- Name: scheduled_transfers fk_rails_0a64136e1d; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfers
    ADD CONSTRAINT fk_rails_0a64136e1d FOREIGN KEY (beneficiary_id) REFERENCES public.beneficiaries(id);


--
-- Name: payment_intents fk_rails_0f4d6344d9; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_0f4d6344d9 FOREIGN KEY (settlement_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: bank_transfers fk_rails_11a8aa0ef8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bank_transfers
    ADD CONSTRAINT fk_rails_11a8aa0ef8 FOREIGN KEY (completion_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: payment_intents fk_rails_12a9c69b8d; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_12a9c69b8d FOREIGN KEY (transfer_destination_id) REFERENCES public.merchants(id);


--
-- Name: card_authorizations fk_rails_13f24ae780; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_authorizations
    ADD CONSTRAINT fk_rails_13f24ae780 FOREIGN KEY (final_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: card_challenges fk_rails_15a5a07826; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_challenges
    ADD CONSTRAINT fk_rails_15a5a07826 FOREIGN KEY (card_id) REFERENCES public.cards(id);


--
-- Name: plans fk_rails_181f3ea324; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.plans
    ADD CONSTRAINT fk_rails_181f3ea324 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: settlement_batches fk_rails_1a74a9d6a3; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settlement_batches
    ADD CONSTRAINT fk_rails_1a74a9d6a3 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: audit_logs fk_rails_1f26bc34ae; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT fk_rails_1f26bc34ae FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: connect_transfers fk_rails_1f8910a3a1; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.connect_transfers
    ADD CONSTRAINT fk_rails_1f8910a3a1 FOREIGN KEY (destination_id) REFERENCES public.merchants(id);


--
-- Name: disputes fk_rails_227af11612; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.disputes
    ADD CONSTRAINT fk_rails_227af11612 FOREIGN KEY (customer_id) REFERENCES public.users(id);


--
-- Name: payment_intents fk_rails_25a561e7ce; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_25a561e7ce FOREIGN KEY (journal_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: api_keys fk_rails_28b436c585; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT fk_rails_28b436c585 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: transfers fk_rails_29d6daaff8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.transfers
    ADD CONSTRAINT fk_rails_29d6daaff8 FOREIGN KEY (sender_id) REFERENCES public.users(id);


--
-- Name: connect_transfers fk_rails_2b6f9a55a5; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.connect_transfers
    ADD CONSTRAINT fk_rails_2b6f9a55a5 FOREIGN KEY (payment_intent_id) REFERENCES public.payment_intents(id);


--
-- Name: postings fk_rails_317b87bc60; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.postings
    ADD CONSTRAINT fk_rails_317b87bc60 FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- Name: payment_requests fk_rails_31aabbb54a; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_requests
    ADD CONSTRAINT fk_rails_31aabbb54a FOREIGN KEY (payer_id) REFERENCES public.users(id);


--
-- Name: risk_cases fk_rails_3214aec0a7; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_cases
    ADD CONSTRAINT fk_rails_3214aec0a7 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: fx_quotes fk_rails_34f6ad1719; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fx_quotes
    ADD CONSTRAINT fk_rails_34f6ad1719 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: honeytokens fk_rails_361274b373; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.honeytokens
    ADD CONSTRAINT fk_rails_361274b373 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: accounts fk_rails_36a7f46cae; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT fk_rails_36a7f46cae FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: webhook_deliveries fk_rails_392378d371; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhook_deliveries
    ADD CONSTRAINT fk_rails_392378d371 FOREIGN KEY (webhook_endpoint_id) REFERENCES public.webhook_endpoints(id);


--
-- Name: bill_payments fk_rails_3a084dcb2b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bill_payments
    ADD CONSTRAINT fk_rails_3a084dcb2b FOREIGN KEY (bank_transfer_id) REFERENCES public.bank_transfers(id);


--
-- Name: invoices fk_rails_3d1522a0d8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT fk_rails_3d1522a0d8 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: ops_approvals fk_rails_3ea77dad77; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ops_approvals
    ADD CONSTRAINT fk_rails_3ea77dad77 FOREIGN KEY (requested_by_id) REFERENCES public.users(id);


--
-- Name: devices fk_rails_410b63ef65; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT fk_rails_410b63ef65 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: chain_anchors fk_rails_41717b8cf5; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_anchors
    ADD CONSTRAINT fk_rails_41717b8cf5 FOREIGN KEY (chain_tx_id) REFERENCES public.chain_txs(id);


--
-- Name: invoices fk_rails_457c900f6e; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT fk_rails_457c900f6e FOREIGN KEY (subscription_id) REFERENCES public.subscriptions(id);


--
-- Name: webhook_endpoints fk_rails_46127e0e95; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhook_endpoints
    ADD CONSTRAINT fk_rails_46127e0e95 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: events fk_rails_47ed2dd46d; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT fk_rails_47ed2dd46d FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: subscriptions fk_rails_4de4461305; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT fk_rails_4de4461305 FOREIGN KEY (test_clock_id) REFERENCES public.test_clocks(id);


--
-- Name: payment_links fk_rails_55dfa7e101; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_links
    ADD CONSTRAINT fk_rails_55dfa7e101 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: risk_alerts fk_rails_586952dc6a; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_alerts
    ADD CONSTRAINT fk_rails_586952dc6a FOREIGN KEY (risk_case_id) REFERENCES public.risk_cases(id);


--
-- Name: payment_intents fk_rails_5947579be4; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_5947579be4 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: transfers fk_rails_5ac317b559; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.transfers
    ADD CONSTRAINT fk_rails_5ac317b559 FOREIGN KEY (journal_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: card_authorizations fk_rails_5d5e37f6c3; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_authorizations
    ADD CONSTRAINT fk_rails_5d5e37f6c3 FOREIGN KEY (hold_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: mandates fk_rails_6020d413d0; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mandates
    ADD CONSTRAINT fk_rails_6020d413d0 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: pots fk_rails_635353f1df; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pots
    ADD CONSTRAINT fk_rails_635353f1df FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: ops_approvals fk_rails_63b1ab3db0; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ops_approvals
    ADD CONSTRAINT fk_rails_63b1ab3db0 FOREIGN KEY (decided_by_id) REFERENCES public.users(id);


--
-- Name: subscriptions fk_rails_63d3df128b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT fk_rails_63d3df128b FOREIGN KEY (plan_id) REFERENCES public.plans(id);


--
-- Name: card_authorizations fk_rails_70d2709cda; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_authorizations
    ADD CONSTRAINT fk_rails_70d2709cda FOREIGN KEY (payment_intent_id) REFERENCES public.payment_intents(id);


--
-- Name: sessions fk_rails_758836b4f0; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT fk_rails_758836b4f0 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: scheduled_transfers fk_rails_7eceab3d49; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfers
    ADD CONSTRAINT fk_rails_7eceab3d49 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: payment_intents fk_rails_811e8433b5; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_811e8433b5 FOREIGN KEY (payment_link_id) REFERENCES public.payment_links(id);


--
-- Name: disputes fk_rails_83cc2051ab; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.disputes
    ADD CONSTRAINT fk_rails_83cc2051ab FOREIGN KEY (payment_intent_id) REFERENCES public.payment_intents(id);


--
-- Name: scheduled_transfer_runs fk_rails_852abc9adb; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfer_runs
    ADD CONSTRAINT fk_rails_852abc9adb FOREIGN KEY (scheduled_transfer_id) REFERENCES public.scheduled_transfers(id);


--
-- Name: invoices fk_rails_858019996b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT fk_rails_858019996b FOREIGN KEY (payment_intent_id) REFERENCES public.payment_intents(id);


--
-- Name: subscriptions fk_rails_85b9d8bf4a; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT fk_rails_85b9d8bf4a FOREIGN KEY (mandate_id) REFERENCES public.mandates(id);


--
-- Name: risk_cases fk_rails_8b12bc13f3; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_cases
    ADD CONSTRAINT fk_rails_8b12bc13f3 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: cards fk_rails_8ef7749967; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cards
    ADD CONSTRAINT fk_rails_8ef7749967 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: credit_lines fk_rails_8f78c277af; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credit_lines
    ADD CONSTRAINT fk_rails_8f78c277af FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: risk_cases fk_rails_8f80675132; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_cases
    ADD CONSTRAINT fk_rails_8f80675132 FOREIGN KEY (assigned_to_id) REFERENCES public.users(id);


--
-- Name: mobile_push_messages fk_rails_92735538cc; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_push_messages
    ADD CONSTRAINT fk_rails_92735538cc FOREIGN KEY (mobile_device_id) REFERENCES public.mobile_devices(id);


--
-- Name: subscriptions fk_rails_933bdff476; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT fk_rails_933bdff476 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: bank_transfers fk_rails_93f66556db; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bank_transfers
    ADD CONSTRAINT fk_rails_93f66556db FOREIGN KEY (journal_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: refunds fk_rails_94ce031b15; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refunds
    ADD CONSTRAINT fk_rails_94ce031b15 FOREIGN KEY (journal_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: payment_intents fk_rails_98ae66af3b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_98ae66af3b FOREIGN KEY (customer_id) REFERENCES public.users(id);


--
-- Name: card_authorizations fk_rails_9a839bc19b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_authorizations
    ADD CONSTRAINT fk_rails_9a839bc19b FOREIGN KEY (card_id) REFERENCES public.cards(id);


--
-- Name: postings fk_rails_9e48d90554; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.postings
    ADD CONSTRAINT fk_rails_9e48d90554 FOREIGN KEY (journal_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: merchants fk_rails_9fb8596d1a; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchants
    ADD CONSTRAINT fk_rails_9fb8596d1a FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: payment_requests fk_rails_a2113806d2; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_requests
    ADD CONSTRAINT fk_rails_a2113806d2 FOREIGN KEY (transfer_id) REFERENCES public.transfers(id);


--
-- Name: webauthn_credentials fk_rails_a4355aef77; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT fk_rails_a4355aef77 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: chain_settlements fk_rails_a4442db44c; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_settlements
    ADD CONSTRAINT fk_rails_a4442db44c FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: chain_settlements fk_rails_ab03a095ac; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_settlements
    ADD CONSTRAINT fk_rails_ab03a095ac FOREIGN KEY (chain_tx_id) REFERENCES public.chain_txs(id);


--
-- Name: risk_alerts fk_rails_acde0d4976; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_alerts
    ADD CONSTRAINT fk_rails_acde0d4976 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: sessions fk_rails_aec6d92ac2; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT fk_rails_aec6d92ac2 FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE SET NULL;


--
-- Name: mandates fk_rails_b017014d88; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mandates
    ADD CONSTRAINT fk_rails_b017014d88 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: notifications fk_rails_b080fb4855; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT fk_rails_b080fb4855 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: webhook_deliveries fk_rails_b1d1ee2779; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhook_deliveries
    ADD CONSTRAINT fk_rails_b1d1ee2779 FOREIGN KEY (event_id) REFERENCES public.events(id);


--
-- Name: accounts fk_rails_b1e30bebc8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT fk_rails_b1e30bebc8 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: kyc_applications fk_rails_b35a5c1ce0; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kyc_applications
    ADD CONSTRAINT fk_rails_b35a5c1ce0 FOREIGN KEY (ops_approval_id) REFERENCES public.ops_approvals(id);


--
-- Name: invoices fk_rails_b692866c6a; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invoices
    ADD CONSTRAINT fk_rails_b692866c6a FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: card_challenges fk_rails_ba1f5c7861; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_challenges
    ADD CONSTRAINT fk_rails_ba1f5c7861 FOREIGN KEY (payment_intent_id) REFERENCES public.payment_intents(id);


--
-- Name: risk_alerts fk_rails_ba83615e84; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.risk_alerts
    ADD CONSTRAINT fk_rails_ba83615e84 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: subscriptions fk_rails_bac99ebabd; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT fk_rails_bac99ebabd FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: split_bills fk_rails_bbf13239a0; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.split_bills
    ADD CONSTRAINT fk_rails_bbf13239a0 FOREIGN KEY (creator_id) REFERENCES public.users(id);


--
-- Name: canary_accounts fk_rails_c10a616767; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.canary_accounts
    ADD CONSTRAINT fk_rails_c10a616767 FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- Name: payment_requests fk_rails_c939717654; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_requests
    ADD CONSTRAINT fk_rails_c939717654 FOREIGN KEY (requester_id) REFERENCES public.users(id);


--
-- Name: chain_settlements fk_rails_ca91b8a0d4; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chain_settlements
    ADD CONSTRAINT fk_rails_ca91b8a0d4 FOREIGN KEY (journal_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: merchants fk_rails_ce25cc2fc8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchants
    ADD CONSTRAINT fk_rails_ce25cc2fc8 FOREIGN KEY (platform_id) REFERENCES public.merchants(id);


--
-- Name: scheduled_transfers fk_rails_cfaf49c68b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_transfers
    ADD CONSTRAINT fk_rails_cfaf49c68b FOREIGN KEY (recipient_id) REFERENCES public.users(id);


--
-- Name: bill_payments fk_rails_d344f1d768; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bill_payments
    ADD CONSTRAINT fk_rails_d344f1d768 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: fx_quotes fk_rails_d74469cd04; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fx_quotes
    ADD CONSTRAINT fk_rails_d74469cd04 FOREIGN KEY (recipient_id) REFERENCES public.users(id);


--
-- Name: kyc_applications fk_rails_d80b141b0f; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kyc_applications
    ADD CONSTRAINT fk_rails_d80b141b0f FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: bank_transfers fk_rails_dc5979ecee; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bank_transfers
    ADD CONSTRAINT fk_rails_dc5979ecee FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: journal_entries fk_rails_e328784b20; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.journal_entries
    ADD CONSTRAINT fk_rails_e328784b20 FOREIGN KEY (ledger_block_id) REFERENCES public.ledger_blocks(id);


--
-- Name: mobile_enrollments fk_rails_e3fec50210; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_enrollments
    ADD CONSTRAINT fk_rails_e3fec50210 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: beneficiaries fk_rails_e4c95811d8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.beneficiaries
    ADD CONSTRAINT fk_rails_e4c95811d8 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: budgets fk_rails_e708f32fd8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.budgets
    ADD CONSTRAINT fk_rails_e708f32fd8 FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: transfers fk_rails_e736543938; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.transfers
    ADD CONSTRAINT fk_rails_e736543938 FOREIGN KEY (recipient_id) REFERENCES public.users(id);


--
-- Name: connect_transfers fk_rails_e7f60c5f90; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.connect_transfers
    ADD CONSTRAINT fk_rails_e7f60c5f90 FOREIGN KEY (platform_id) REFERENCES public.merchants(id);


--
-- Name: api_keys fk_rails_e939686f21; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT fk_rails_e939686f21 FOREIGN KEY (rolled_to_id) REFERENCES public.api_keys(id);


--
-- Name: mobile_push_messages fk_rails_ed05c7eda7; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_push_messages
    ADD CONSTRAINT fk_rails_ed05c7eda7 FOREIGN KEY (notification_id) REFERENCES public.notifications(id) ON DELETE CASCADE;


--
-- Name: test_clocks fk_rails_eebb376d88; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.test_clocks
    ADD CONSTRAINT fk_rails_eebb376d88 FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: canary_hits fk_rails_f0a02f9a4d; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.canary_hits
    ADD CONSTRAINT fk_rails_f0a02f9a4d FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- Name: payment_intents fk_rails_f1c3e0a032; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_f1c3e0a032 FOREIGN KEY (invoice_id) REFERENCES public.invoices(id);


--
-- Name: mobile_devices fk_rails_f61b19cc7b; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_devices
    ADD CONSTRAINT fk_rails_f61b19cc7b FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: mobile_refresh_tokens fk_rails_fa71c6f511; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mobile_refresh_tokens
    ADD CONSTRAINT fk_rails_fa71c6f511 FOREIGN KEY (mobile_device_id) REFERENCES public.mobile_devices(id);


--
-- Name: bank_transfers fk_rails_fbd34ff84f; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bank_transfers
    ADD CONSTRAINT fk_rails_fbd34ff84f FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: payment_intents fk_rails_fc65465adc; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_intents
    ADD CONSTRAINT fk_rails_fc65465adc FOREIGN KEY (card_id) REFERENCES public.cards(id);


--
-- Name: payment_requests fk_rails_ff29047f25; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.payment_requests
    ADD CONSTRAINT fk_rails_ff29047f25 FOREIGN KEY (split_bill_id) REFERENCES public.split_bills(id);


--
-- Name: card_challenges fk_rails_ff78192d9e; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.card_challenges
    ADD CONSTRAINT fk_rails_ff78192d9e FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: ledger_audit_records ledger_audit_records_journal_entry_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_audit_records
    ADD CONSTRAINT ledger_audit_records_journal_entry_id_fkey FOREIGN KEY (journal_entry_id) REFERENCES public.journal_entries(id);


--
-- Name: ledger_audit_seals ledger_audit_seals_first_record_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_audit_seals
    ADD CONSTRAINT ledger_audit_seals_first_record_id_fkey FOREIGN KEY (first_record_id) REFERENCES public.ledger_audit_records(id);


--
-- Name: ledger_audit_seals ledger_audit_seals_last_record_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_audit_seals
    ADD CONSTRAINT ledger_audit_seals_last_record_id_fkey FOREIGN KEY (last_record_id) REFERENCES public.ledger_audit_records(id);


--
-- Name: ledger_blocks ledger_blocks_audit_seal_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ledger_blocks
    ADD CONSTRAINT ledger_blocks_audit_seal_id_fkey FOREIGN KEY (audit_seal_id) REFERENCES public.ledger_audit_seals(id);


--
-- Name: merchant_breakers merchant_breakers_merchant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchant_breakers
    ADD CONSTRAINT merchant_breakers_merchant_id_fkey FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: merchant_breakers merchant_breakers_reset_by_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.merchant_breakers
    ADD CONSTRAINT merchant_breakers_reset_by_id_fkey FOREIGN KEY (reset_by_id) REFERENCES public.users(id);


--
-- Name: money_out_freezes money_out_freezes_clear_approval_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.money_out_freezes
    ADD CONSTRAINT money_out_freezes_clear_approval_id_fkey FOREIGN KEY (clear_approval_id) REFERENCES public.ops_approvals(id);


--
-- Name: money_out_freezes money_out_freezes_cleared_by_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.money_out_freezes
    ADD CONSTRAINT money_out_freezes_cleared_by_id_fkey FOREIGN KEY (cleared_by_id) REFERENCES public.users(id);


--
-- Name: screening_results screening_results_merchant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.screening_results
    ADD CONSTRAINT screening_results_merchant_id_fkey FOREIGN KEY (merchant_id) REFERENCES public.merchants(id);


--
-- Name: screening_results screening_results_risk_alert_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.screening_results
    ADD CONSTRAINT screening_results_risk_alert_id_fkey FOREIGN KEY (risk_alert_id) REFERENCES public.risk_alerts(id);


--
-- Name: screening_results screening_results_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.screening_results
    ADD CONSTRAINT screening_results_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- PostgreSQL database dump complete
--

SET search_path TO "$user", public;

INSERT INTO "schema_migrations" (version) VALUES
('20261221500001'),
('20261221300002'),
('20261221300001'),
('20261221100001'),
('20261221050010'),
('20261220060004'),
('20261220060003'),
('20261220060002'),
('20261220060001'),
('20261219400002'),
('20261219400001'),
('20261219300001'),
('20261219100002'),
('20261219100001'),
('20261219010003'),
('20261219010002'),
('20261219010001'),
('20261218200001'),
('20261218000007'),
('20261218000006'),
('20261218000005'),
('20261218000004'),
('20261218000003'),
('20261218000002'),
('20261218000001');

