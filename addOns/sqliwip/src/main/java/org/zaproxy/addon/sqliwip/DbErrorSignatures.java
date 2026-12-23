/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.sqliwip;

import java.util.List;
import java.util.Optional;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.zaproxy.zap.model.Tech;
import org.zaproxy.zap.model.TechSet;

/**
 * Centralized per-DBMS error-message signatures.
 *
 * <p>The signatures are real driver and engine error strings, kept to the set of engines worth
 * distinguishing. The class is standalone so it can be tested and reused independently.
 */
public final class DbErrorSignatures {

    /** A database engine and the response fragments that indicate its error output. */
    public enum Dbms {
        MYSQL(
                Tech.MySQL,
                "MySQL",
                List.of("com.mysql.jdbc.exceptions", "org.gjt.mm.mysql"),
                List.of(
                        "You have an error in your SQL syntax",
                        "The used SELECT statements have a different number of columns"),
                List.of(
                        "You have an error in your SQL syntax",
                        "The used SELECT statements have a different number of columns")),
        MSSQL(
                Tech.MsSQL,
                "Microsoft SQL Server",
                List.of(
                        "com.microsoft.sqlserver.jdbc",
                        "com.microsoft.jdbc",
                        "com.inet.tds",
                        "com.ashna.jturbo",
                        "weblogic.jdbc.mssqlserver"),
                List.of(
                        "[SQLServer]",
                        "[SQLServer 2000 Driver for JDBC]",
                        "80040e14",
                        "800a0bcd",
                        "80040e57",
                        "Unclosed quotation mark after the character string",
                        "[Microsoft][SQLServer",
                        "All queries in an SQL statement containing a UNION operator must have an"
                                + " equal number of expressions in their target lists",
                        "All queries combined using a UNION, INTERSECT or EXCEPT operator must have"
                                + " an equal number of expressions in their target lists"),
                List.of(
                        "All queries in an SQL statement containing a UNION operator must have an"
                                + " equal number of expressions in their target lists",
                        "All queries combined using a UNION, INTERSECT or EXCEPT operator must have"
                                + " an equal number of expressions in their target lists")),
        ORACLE(
                Tech.Oracle,
                "Oracle",
                List.of("oracle.jdbc"),
                List.of(
                        "ORA-00933",
                        "ORA-06512",
                        "SQL command not properly ended",
                        "ORA-00942",
                        "ORA-29257",
                        "ORA-00932",
                        "query block has incorrect number of result columns",
                        "ORA-01789"),
                List.of("query block has incorrect number of result columns", "ORA-01789")),
        DB2(
                Tech.Db2,
                "IBM DB2",
                List.of("com.ibm.db2.jcc", "COM.ibm.db2.jdbc"),
                List.of("DB2 SQL Error", "[IBM][CLI Driver][DB2"),
                List.of(),
                // SQL0104N: An unexpected token "'" was found following "...".
                List.of("An unexpected token .{1,255} was found following")),
        // Derby, covers both renderings of the same parse error: "Syntax error: Encountered ..."
        // and "ERROR 42X01: Syntax error: Encountered ..."
        DERBY(
                EngineTechs.DERBY,
                "Apache Derby",
                List.of("org.apache.derby"),
                List.of("ERROR 42X", "Syntax error: Encountered"),
                List.of()),
        POSTGRESQL(
                Tech.PostgreSQL,
                "PostgreSQL",
                List.of("org.postgresql"),
                List.of(
                        "unterminated quoted string at or near",
                        "syntax error at or near",
                        "each UNION query must have the same number of columns"),
                List.of("each UNION query must have the same number of columns")),
        // SQL Server says "Unclosed quotation mark", so this wording is Sybase's own.
        SYBASE(
                Tech.Sybase,
                "Sybase",
                List.of("com.sybase.jdbc"),
                List.of("Unclosed quote before the character string"),
                List.of()),
        FIREBIRD(
                Tech.Firebird,
                "Firebird",
                List.of("org.firebirdsql.jdbc"),
                List.of("Dynamic SQL Error", "Token unknown - line"),
                List.of()),
        HYPERSONIC(
                Tech.HypersonicSQL,
                "Hypersonic SQL",
                List.of("org.hsql"),
                List.of(
                        "Unexpected token , requires FROM in statement",
                        "Unexpected end of command in statement",
                        "Column count does not match in statement",
                        "Table not found in statement"),
                List.of(
                        "Unexpected end of command in statement",
                        "Column count does not match in statement"),
                // HSQLDB names the offending token and the statement; the bare "Unexpected
                // token:" is also what JavaScript and JSON parsers say, so the statement suffix
                // is what makes this an engine message.
                List.of("Unexpected token: .{1,255} in statement \\[")),
        SYBASE_ANY(
                Tech.Sybase,
                "Sybase SQL Anywhere",
                List.of("sybase.jdbc.sqlanywhere"),
                List.of(),
                List.of(),
                // SQLCODE -131: Syntax error near 'token' on line n.
                List.of("Syntax error near .{1,255} on line \\d+")),
        CLOUDSCAPE(
                EngineTechs.DERBY,
                "Cloudscape",
                List.of("db2j.", "COM.cloudscape", "RmiJdbc.RJDriver"),
                List.of(),
                List.of()),
        SQLITE(
                Tech.SQLite,
                "SQLite",
                List.of(),
                List.of(
                        "SQLITE_ERROR",
                        "SELECTs to the left and right of UNION do not have the same number of"
                                + " result columns"),
                List.of(
                        "SELECTs to the left and right of UNION do not have the same number of"
                                + " result columns"),
                // Matches a raw engine message with no driver prefix, for example near "'": syntax
                // error, and the captured text becomes the alert evidence.
                List.of("near \".{1,255}\": syntax error")),
        // Signatures that no single engine owns, so they carry no engine label and, like the
        // driver-framework ones, are confirmed by a second probe before they are trusted. The
        // driver packages of engines with no message text of their own (Informix, InstantDB,
        // Interbase, Pointbase, and Ingres) are here too, as a package name alone does not say
        // which engine, or whether a database error, produced it:
        // "[Microsoft][ODBC" prefixes ODBC driver messages from Access, Excel and others (SQL
        // Server's own are matched above), "SQLSTATE[HY" is PDO's rendering of the general-error
        // class for any driver (it is also what a refused connection prints), and
        // "net.sourceforge.jtds.jdbc" is a driver that serves both SQL Server and Sybase.
        GENERIC(
                "Generic SQL RDBMS",
                List.of(
                        "[Microsoft][ODBC",
                        "SQLSTATE[HY",
                        "com.ibatis.common.jdbc",
                        "org.hibernate",
                        "net.sourceforge.jtds.jdbc",
                        "sun.jdbc.odbc",
                        "[ODBC Driver Manager]",
                        "ODBC driver does not support",
                        "System.Data.OleDb",
                        "java.sql.SQLException",
                        "com.informix.jdbc",
                        "org.enhydra.instantdb.jdbc",
                        "jdbc.idb",
                        "interbase.interclient",
                        "com.pointbase.jdbc",
                        "com.ingres.jdbc"));

        private final Optional<Tech> tech;
        private final List<Tech> scopeTechs;
        private final String label;
        private final List<Pattern> packagePatterns;
        private final List<Pattern> patterns;
        private final List<String> unionFragments;
        private final List<Pattern> regexPatterns;

        Dbms(
                Tech tech,
                String label,
                List<String> packageFragments,
                List<String> literalFragments,
                List<String> unionFragments) {
            this(tech, label, packageFragments, literalFragments, unionFragments, List.of());
        }

        /**
         * @param packageFragments driver or class names. They show a database driver was involved,
         *     not that a query failed, so a match on one alone needs a confirmation probe.
         * @param literalFragments error message text
         * @param unionFragments the subset of messages specific to a UNION column mismatch
         * @param regexFragments error messages that interpolate text and so cannot be literal
         */
        Dbms(
                Tech tech,
                String label,
                List<String> packageFragments,
                List<String> literalFragments,
                List<String> unionFragments,
                List<String> regexFragments) {
            this.tech = Optional.of(tech);
            // MariaDB reports MySQL-style errors, so enabling either one covers these signatures.
            this.scopeTechs =
                    tech == Tech.MySQL ? List.of(Tech.MySQL, Tech.MariaDB) : List.of(tech);
            this.label = label;
            this.packagePatterns =
                    packageFragments.stream().map(DbErrorSignatures::literal).toList();
            this.patterns = literalFragments.stream().map(DbErrorSignatures::literal).toList();
            this.unionFragments = unionFragments;
            this.regexPatterns = regexFragments.stream().map(DbErrorSignatures::pattern).toList();
        }

        Dbms(String label, List<String> literalFragments) {
            this.tech = Optional.empty();
            this.scopeTechs = List.of();
            this.label = label;
            this.packagePatterns = List.of();
            this.patterns = literalFragments.stream().map(DbErrorSignatures::literal).toList();
            this.unionFragments = List.of();
            this.regexPatterns = List.of();
        }

        public String getLabel() {
            return label;
        }

        /** The tech constant for this engine, if any (GENERIC has none). */
        public Optional<Tech> getTech() {
            return tech;
        }

        /**
         * Whether this engine is in scope. The generic group has no tech and is always in scope.
         *
         * @param scope the tech scope to check
         * @return {@code true} if the engine is in scope
         */
        public boolean isInScope(TechSet scope) {
            return scopeTechs.isEmpty() || scopeTechs.stream().anyMatch(scope::includes);
        }

        /** UNION-specific error fragments for this engine. */
        public List<String> getUnionFragments() {
            return unionFragments;
        }

        /** Whether {@code text} contains any of this engine's error fragments. */
        public boolean matches(String text) {
            return findMatchedFragment(text).isPresent();
        }

        /** The first of this engine's error fragments found in {@code text}, if any. */
        public Optional<String> findMatchedFragment(String text) {
            return findMatch(text).map(MatchResult::group);
        }

        /**
         * The first of this engine's error fragments found in {@code text}, with its position. The
         * text as it appears in the response is the evidence, not the signature as listed.
         */
        public Optional<MatchResult> findMatch(String text) {
            if (text == null || text.isEmpty()) {
                return Optional.empty();
            }
            return Stream.of(patterns, regexPatterns, packagePatterns)
                    .flatMap(List::stream)
                    .map(pattern -> pattern.matcher(text))
                    .filter(Matcher::find)
                    .map(Matcher::toMatchResult)
                    .findFirst();
        }

        /**
         * Whether a match in {@code text} needs a confirmation probe before it is trusted: the
         * generic group always does, and an engine does when only a driver package name matched,
         * with no error message text.
         */
        public boolean needsConfirmation(String text) {
            return tech.isEmpty()
                    || Stream.concat(patterns.stream(), regexPatterns.stream())
                            .noneMatch(pattern -> pattern.matcher(text).find());
        }
    }

    private DbErrorSignatures() {}

    /**
     * Compiles a literal signature. One that starts with a letter has to start a token, so a short
     * fragment such as {@code ids.sql} does not match inside {@code bids.sql}. Fragments that start
     * otherwise (a bracket, or a hex code that may follow {@code 0x}) match anywhere.
     */
    private static Pattern literal(String fragment) {
        String quoted = Pattern.quote(fragment);
        String regex = Character.isLetter(fragment.codePointAt(0)) ? "(?<!\\w)" + quoted : quoted;
        return Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
    }

    /**
     * Compiles an unquoted regex signature, for engine messages that interpolate the offending
     * token and so cannot be listed as a fixed fragment.
     *
     * <p>Wildcards are strongly encouraged to be bounded (for example {@code .{1,255}} rather than
     * {@code .+}): responses can be large single-line bodies, and the matched text becomes the
     * alert evidence.
     */
    private static Pattern pattern(String regex) {
        return Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
    }

    /**
     * Filters the list of database engines to only those whose Tech is in scope. GENERIC (which has
     * no Tech) is always included.
     *
     * @param scope the tech scope to filter by
     * @return list of engines whose Tech is in scope, or all if scope is null
     */
    public static List<Dbms> inTechScope(TechSet scope) {
        if (scope == null) {
            return List.of(Dbms.values());
        }
        return Stream.of(Dbms.values()).filter(dbms -> dbms.isInScope(scope)).toList();
    }

    /**
     * Finds the {@link Dbms} whose error signature appears in {@code responseBody}: the first one
     * whose error message matched, otherwise the first one with any match (a driver package name,
     * or the generic group), so callers can report a precise engine when possible.
     *
     * @param responseBody the response body to search
     * @return the matching engine, or empty if no signature matched
     */
    public static Optional<Dbms> identify(String responseBody) {
        return identify(responseBody, null);
    }

    /**
     * Like {@link #identify(String)}, but only considers the engines in scope (see {@link
     * #inTechScope}).
     *
     * @param responseBody the response body to search
     * @param scope the tech scope to filter by, or {@code null} for every engine
     * @return the matching engine, or empty if no in-scope signature matched
     */
    public static Optional<Dbms> identify(String responseBody, TechSet scope) {
        List<Dbms> candidates = inTechScope(scope);
        // An engine's error message outranks a driver package name that merely appears first, as
        // only the message is trusted without a confirmation probe.
        Optional<Dbms> byMessage =
                candidates.stream()
                        .filter(dbms -> dbms.matches(responseBody))
                        .filter(dbms -> !dbms.needsConfirmation(responseBody))
                        .findFirst();
        if (byMessage.isPresent()) {
            return byMessage;
        }
        return candidates.stream().filter(dbms -> dbms.matches(responseBody)).findFirst();
    }
}
