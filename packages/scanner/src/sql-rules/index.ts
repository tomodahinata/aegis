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
import { materializedViewInApi, securityDefinerView } from './views';

/**
 * The built-in Supabase RLS verification rules (zero-false-positive on a correct RLS design), the views that
 * bypass RLS (owner's-rights views and materialized views the API roles can reach), plus the low-confidence
 * review prompt for access-relevant SQL the model could not interpret.
 */
export const ALL_SQL_RULES: readonly SqlRule[] = [
  tableWithoutRls,
  securityDefinerSearchPath,
  writePolicyWithoutCheck,
  permissiveWritePolicy,
  policyNotOwnerScoped,
  anonWritablePolicy,
  anonTableGrant,
  securityDefinerView,
  materializedViewInApi,
  unanalyzedAccessSql,
];

export {
  anonTableGrant,
  anonWritablePolicy,
  materializedViewInApi,
  permissiveWritePolicy,
  policyNotOwnerScoped,
  securityDefinerSearchPath,
  securityDefinerView,
  tableWithoutRls,
  unanalyzedAccessSql,
  writePolicyWithoutCheck,
};
