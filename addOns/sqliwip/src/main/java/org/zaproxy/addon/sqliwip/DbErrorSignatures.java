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
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.zaproxy.zap.model.Tech;
import org.zaproxy.zap.model.TechSet;

/**
 * Centralized per-DBMS error-message signatures.
 *
 * <p>The generic SQL injection rule (id 40018) has an equivalent list, but it's a ~200 line inline
 * enum private to that one class -- nowhere else in the repo can reuse it. This is that data,
 * pulled out into its own standalone, independently testable class, with the same underlying
 * signatures (they're real driver/engine error strings, not guesses -- no reason to reinvent them)
 * but a deliberately smaller set of engines: the ones actually worth distinguishing rather than
 * every RDBMS 40018 has ever accumulated a signature for.
 */
public final class DbErrorSignatures {

    /** A database engine and the response fragments that indicate its error output. */
    public enum Dbms {
        MYSQL(
                Tech.MySQL,
                "MySQL",
                List.of(
                        "You have an error in your SQL syntax",
                        "com.mysql.jdbc.exceptions",
                        "org.gjt.mm.mysql",
                        "ODBC driver does not support",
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
                        "weblogic.jdbc.mssqlserver",
                        "[SQLServer]",
                        "[SQLServer 2000 Driver for JDBC]",
                        "net.sourceforge.jtds.jdbc",
                        "80040e14",
                        "800a0bcd",
                        "80040e57",
                        "ODBC driver does not support",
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
                List.of(
                        "oracle.jdbc",
                        "ORA-00933",
                        "ORA-06512",
                        "SQL command not properly ended",
                        "ORA-00942",
                        "ORA-29257",
                        "ORA-00932",
                        "query block has incorrect number of result columns",
                        "ORA-01789"),
                List.of("query block has incorrect number of result columns", "ORA-01789")),
        DB2(Tech.Db2, "IBM DB2", List.of("com.ibm.db2.jcc", "COM.ibm.db2.jdbc"), List.of()),
        // Derby (AltoroJ's engine, so the demo login prints these when a quote breaks the query),
        // covers both renderings of the same parse error: "Syntax error: Encountered ..." and
        // "ERROR 42X01: Syntax error: Encountered ..."
        DERBY(
                Tech.Db,
                "Apache Derby",
                List.of("org.apache.derby", "ERROR 42X", "Syntax error: Encountered"),
                List.of()),
        POSTGRESQL(
                Tech.PostgreSQL,
                "PostgreSQL",
                List.of(
                        "org.postgresql.util.PSQLException",
                        "org.postgresql",
                        "unterminated quoted string at or near",
                        "syntax error at or near",
                        "each UNION query must have the same number of columns"),
                List.of("each UNION query must have the same number of columns")),
        SYBASE(
                Tech.Sybase,
                "Sybase",
                List.of("com.sybase.jdbc", "net.sourceforge.jtds.jdbc"),
                List.of()),
        INFORMIX(Tech.Db, "Informix", List.of("com.informix.jdbc"), List.of()),
        FIREBIRD(Tech.Firebird, "Firebird", List.of("org.firebirdsql.jdbc"), List.of()),
        IDSSERVER(Tech.Db, "IDS Server", List.of("ids.sql"), List.of()),
        INSTANTDB(
                Tech.Db, "InstantDB", List.of("org.enhydra.instantdb.jdbc", "jdbc.idb"), List.of()),
        INTERBASE(Tech.Db, "Interbase", List.of("interbase.interclient"), List.of()),
        HYPERSONIC(
                Tech.HypersonicSQL,
                "Hypersonic SQL",
                List.of(
                        "org.hsql",
                        "hSql.",
                        "Unexpected token , requires FROM in statement",
                        "Unexpected end of command in statement",
                        "Column count does not match in statement",
                        "Table not found in statement"),
                List.of(
                        "Unexpected end of command in statement",
                        "Column count does not match in statement")),
        SYBASE_ANY(
                Tech.Sybase, "Sybase SQL Anywhere", List.of("sybase.jdbc.sqlanywhere"), List.of()),
        POINTBASE(Tech.Db, "Pointbase", List.of("com.pointbase.jdbc"), List.of()),
        CLOUDSCAPE(
                Tech.Db,
                "Cloudscape",
                List.of("db2j.", "COM.cloudscape", "RmiJdbc.RJDriver"),
                List.of()),
        INGRES(Tech.Db, "Ingres", List.of("com.ingres.jdbc"), List.of()),
        SQLITE(
                Tech.SQLite,
                "SQLite",
                List.of(
                        "SQLITE_ERROR",
                        "SELECTs to the left and right of UNION do not have the same number of"
                                + " result columns"),
                List.of(
                        "SELECTs to the left and right of UNION do not have the same number of"
                                + " result columns"),
                // 40018 carries the same shape but quoted, which never matches a real message;
                // compiled unquoted here so a raw engine message with no driver prefix -- near
                // "'": syntax error, the WAVSEP 500Error / corpus sqlite-error-in-500 shape
                // -- matches, and the captured text becomes the alert evidence.
                List.of("near \".+\": syntax error")),
        // Signatures that no single engine owns, so they carry no engine label and, like the
        // driver-framework ones, are confirmed by a second probe before they are trusted:
        // "[Microsoft]" prefixes ODBC/OLE DB messages from Access, Excel and others as well as SQL
        // Server, "SQLSTATE[HY" is PDO's rendering of the general-error class for any driver (it
        // is also what a refused connection prints), and "Unexpected token:" is what JavaScript and
        // JSON parsers say too.
        GENERIC(
                "Generic SQL RDBMS",
                List.of(
                        "[Microsoft]",
                        "SQLSTATE[HY",
                        "Unexpected token:",
                        "com.ibatis.common.jdbc",
                        "org.hibernate",
                        "sun.jdbc.odbc",
                        "[ODBC Driver Manager]",
                        "ODBC driver does not support",
                        "System.Data.OleDb",
                        "java.sql.SQLException"));

        private final Optional<Tech> tech;
        private final String label;
        private final List<String> fragments;
        private final List<Pattern> patterns;
        private final List<String> unionFragments;
        private final List<Pattern> regexPatterns;

        Dbms(Tech tech, String label, List<String> literalFragments, List<String> unionFragments) {
            this(tech, label, literalFragments, unionFragments, List.of());
        }

        Dbms(
                Tech tech,
                String label,
                List<String> literalFragments,
                List<String> unionFragments,
                List<String> regexFragments) {
            this.tech = Optional.of(tech);
            this.label = label;
            this.fragments = literalFragments;
            this.patterns = literalFragments.stream().map(DbErrorSignatures::literal).toList();
            this.unionFragments = unionFragments;
            this.regexPatterns = regexFragments.stream().map(DbErrorSignatures::pattern).toList();
        }

        Dbms(String label, List<String> literalFragments) {
            this.tech = Optional.empty();
            this.label = label;
            this.fragments = literalFragments;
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
            if (text == null || text.isEmpty()) {
                return Optional.empty();
            }
            for (int i = 0; i < patterns.size(); i++) {
                if (patterns.get(i).matcher(text).find()) {
                    return Optional.of(fragments.get(i));
                }
            }
            // Regex signatures carry no fixed fragment to report: the matched text is the evidence.
            for (Pattern regex : regexPatterns) {
                Matcher matcher = regex.matcher(text);
                if (matcher.find()) {
                    return Optional.of(matcher.group());
                }
            }
            return Optional.empty();
        }
    }

    private DbErrorSignatures() {}

    private static Pattern literal(String fragment) {
        return Pattern.compile(Pattern.quote(fragment), Pattern.CASE_INSENSITIVE);
    }

    /**
     * Compiles an unquoted regex signature, for engine messages that interpolate the offending
     * token and so cannot be listed as a fixed fragment.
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
        return Stream.of(Dbms.values())
                .filter(dbms -> dbms.getTech().map(scope::includes).orElse(true))
                .toList();
    }

    /**
     * Finds the first {@link Dbms} whose error signature appears in {@code responseBody}, checking
     * specific engines before the generic fallback so callers can report a precise engine when
     * possible.
     *
     * @param responseBody the response body to search
     * @return the matching engine, or empty if no signature matched
     */
    public static Optional<Dbms> identify(String responseBody) {
        for (Dbms dbms : Dbms.values()) {
            if (dbms.matches(responseBody)) {
                return Optional.of(dbms);
            }
        }
        return Optional.empty();
    }
}
