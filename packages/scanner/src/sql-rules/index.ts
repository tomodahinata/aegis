import type { SqlRule } from '../sql-rule';
import {
  anonTableGrant,
  anonWritablePolicy,
  permissiveWritePolicy,
  policyNotOwnerScoped,
  securityDefinerSearchPath,
  tableWithoutRls,
  writePolicyWithoutCheck,
} from './rls';
import { unanalyzedAccessSql } from './unanalyzed';

/**
 * The built-in Supabase RLS verification rules (zero-false-positive on a correct RLS design), plus the
 * low-confidence review prompt for access-relevant SQL the model could not interpret.
 */
export const ALL_SQL_RULES: readonly SqlRule[] = [
  tableWithoutRls,
  securityDefinerSearchPath,
  writePolicyWithoutCheck,
  permissiveWritePolicy,
  policyNotOwnerScoped,
  anonWritablePolicy,
  anonTableGrant,
  unanalyzedAccessSql,
];

export {
  anonTableGrant,
  anonWritablePolicy,
  permissiveWritePolicy,
  policyNotOwnerScoped,
  securityDefinerSearchPath,
  tableWithoutRls,
  unanalyzedAccessSql,
  writePolicyWithoutCheck,
};
