-- The pg_dump / `supabase db dump` spelling of Supabase's `(select auth.…())` idiom: a scalar subquery
-- with a QUOTED alias. It must read exactly like the bare call. The service_role policy (no TO clause,
-- FOR ALL) was once classified as a row-state predicate and reported as rls/anon-writable.
CREATE TABLE IF NOT EXISTS "public"."dumped_notes" (
    "id" "uuid" NOT NULL,
    "user_id" "uuid" NOT NULL,
    "body" "text"
);

ALTER TABLE "public"."dumped_notes" ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Service role manages notes" ON "public"."dumped_notes" USING ((( SELECT "auth"."role"() AS "role") = 'service_role'::"text"));

CREATE POLICY "Owners update their notes" ON "public"."dumped_notes" FOR UPDATE USING ((( SELECT "auth"."uid"() AS "uid") = "user_id")) WITH CHECK ((( SELECT "auth"."uid"() AS "uid") = "user_id"));

CREATE POLICY "Admins delete notes" ON "public"."dumped_notes" FOR DELETE USING (((( SELECT "auth"."jwt"() AS "jwt") ->> 'role'::"text") = 'admin'::"text"));
