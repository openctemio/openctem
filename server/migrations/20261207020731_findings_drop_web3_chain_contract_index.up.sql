-- findings: drop idx_findings_web3_chain_contract, from the baseline.
-- No query filters, joins or sorts on web3_chain or web3_contract_address.
-- Production statistics (about eight weeks) show no scan; no list, filter,
-- search or dashboard query on the 500k-finding volume dataset needs it.
-- Every insert, and every non-HOT update, of a row it covers wrote to it.
--
-- Live impact: dropped CONCURRENTLY (no lock that blocks reads or writes of
-- findings); the only statement in this file because CONCURRENTLY cannot run
-- inside a transaction. No data changes; the down builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_web3_chain_contract;
