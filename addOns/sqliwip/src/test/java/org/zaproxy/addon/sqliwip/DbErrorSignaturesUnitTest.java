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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.addon.sqliwip.DbErrorSignatures.Dbms;
import org.zaproxy.zap.model.Tech;
import org.zaproxy.zap.model.TechSet;

/** Pure-logic unit test for {@link DbErrorSignatures} -- no HTTP server needed. */
class DbErrorSignaturesUnitTest {

    /** A login page that prints the SQLException message verbatim. */
    private static final String DERBY_LOGIN_PAGE =
            """
            <span id="message" style="color:#FF0066;font-size:12pt;font-weight:bold;">\
            Syntax error: Encountered "<EOF>" at line 1, column 79.</span>""";

    static Stream<Arguments> errorBodies() {
        return Stream.of(
                Arguments.of(
                        "<html>Warning: You have an error in your SQL syntax; check the manual",
                        Dbms.MYSQL),
                Arguments.of("you HAVE AN error in your sql SYNTAX", Dbms.MYSQL),
                Arguments.of("ORA-00933: SQL command not properly ended", Dbms.ORACLE),
                // A raw engine message in a 500 response, with no driver prefix.
                Arguments.of(
                        "<html>Error executing statement: near \"'\": syntax error</html>",
                        Dbms.SQLITE),
                Arguments.of(
                        "<html>Unexpected token: ' in statement [select * from t where a='']</html>",
                        Dbms.HYPERSONIC),
                Arguments.of(DERBY_LOGIN_PAGE, Dbms.DERBY),
                Arguments.of("DB2 SQL Error: SQLCODE=-104, SQLSTATE=42601, SQLERRMC=;", Dbms.DB2),
                Arguments.of("SQL0104N  An unexpected token \"'\" was found following", Dbms.DB2),
                Arguments.of("[IBM][CLI Driver][DB2/LINUXX8664] SQL0104N", Dbms.DB2),
                Arguments.of(
                        "Dynamic SQL Error; SQL error code = -104; Token unknown - line 1, column 15",
                        Dbms.FIREBIRD),
                Arguments.of("Unclosed quote before the character string ')'.", Dbms.SYBASE),
                Arguments.of("ASA Error -131: Syntax error near ''' on line 1", Dbms.SYBASE_ANY),
                // Short fragments match at the start of a token.
                Arguments.of("Class.forName(\"jdbc.idbDriver\")", Dbms.GENERIC),
                Arguments.of(
                        "java.lang.ClassNotFoundException: org.hsql.jdbcDriver", Dbms.HYPERSONIC),
                Arguments.of("at com.ibm.db2j.core.Error", Dbms.CLOUDSCAPE),
                // A hex code can follow 0x.
                Arguments.of("Error 0x80040e14 in provider", Dbms.MSSQL),
                // Strings no single engine owns resolve to the generic group.
                Arguments.of("[Microsoft] ODBC driver does not support this", Dbms.GENERIC),
                Arguments.of("net.sourceforge.jtds.jdbc.Driver failed", Dbms.GENERIC),
                Arguments.of("com.informix.jdbc.IfxSqliException", Dbms.GENERIC),
                Arguments.of("com.ingres.jdbc.IngresException", Dbms.GENERIC),
                Arguments.of("com.pointbase.jdbc.jdbcException", Dbms.GENERIC),
                Arguments.of("interbase.interclient.Driver", Dbms.GENERIC),
                Arguments.of("org.enhydra.instantdb.jdbc.Driver", Dbms.GENERIC),
                Arguments.of(
                        "[Microsoft][ODBC Microsoft Access Driver] Syntax error in string in query",
                        Dbms.GENERIC),
                Arguments.of(
                        "500 Internal Server Error: java.sql.SQLException: something broke",
                        Dbms.GENERIC));
    }

    @ParameterizedTest
    @MethodSource("errorBodies")
    void shouldIdentifyEngineFromErrorText(String body, Dbms expected) {
        // When
        Optional<Dbms> result = DbErrorSignatures.identify(body);
        // Then
        assertThat(result, is(equalTo(Optional.of(expected))));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                // Other parsers also say "Unexpected token".
                "SyntaxError: Unexpected token ' in JSON at position 5; Unexpected token: '",
                "<p>Product: [Microsoft] Office 365</p>",
                // Short fragments do not match inside a longer word.
                "<a href=\"/files/bids.sql\">bids.sql</a>",
                "see mydb2j.txt and xjdbc.idb",
                "<html><body>Welcome back, valued customer!</body></html>"
            })
    void shouldNotIdentifyNonDatabaseContent(String body) {
        // When
        Optional<Dbms> result = DbErrorSignatures.identify(body);
        // Then
        assertThat(result.isPresent(), is(false));
    }

    @Test
    void shouldReportThePositionOfTheMatchNotOfAnEarlierLookalike() {
        // Given
        String body = "xjdbc.idb at jdbc.idbDriver";
        // When
        int start = Dbms.GENERIC.findMatch(body).orElseThrow().start();
        // Then
        assertThat(start, is(equalTo(body.indexOf(" jdbc.idb") + 1)));
    }

    static Stream<Arguments> confirmationNeeds() {
        return Stream.of(
                Arguments.of(Dbms.MYSQL, "You have an error in your SQL syntax", false),
                Arguments.of(Dbms.MYSQL, "com.mysql.jdbc.exceptions.Timeout", true),
                // A message alongside the package is enough.
                Arguments.of(
                        Dbms.MYSQL,
                        "com.mysql.jdbc.exceptions: You have an error in your SQL syntax",
                        false),
                Arguments.of(Dbms.ORACLE, "ORA-00933: SQL command not properly ended", false),
                Arguments.of(Dbms.ORACLE, "oracle.jdbc.OracleDriver", true),
                Arguments.of(Dbms.POSTGRESQL, "org.postgresql.util.PSQLException", true),
                Arguments.of(Dbms.DB2, "com.ibm.db2.jcc.am.SqlException", true),
                Arguments.of(Dbms.DB2, "com.ibm.db2.jcc.am.SqlException: DB2 SQL Error", false),
                Arguments.of(Dbms.FIREBIRD, "Dynamic SQL Error", false),
                Arguments.of(Dbms.SYBASE, "Unclosed quote before the character string", false),
                Arguments.of(Dbms.GENERIC, "java.sql.SQLException", true));
    }

    @ParameterizedTest
    @MethodSource("confirmationNeeds")
    void shouldNeedConfirmationUnlessAnEngineMessageMatched(
            Dbms dbms, String body, boolean expected) {
        // When
        boolean needed = dbms.needsConfirmation(body);
        // Then
        assertThat(needed, is(expected));
    }

    @Test
    void shouldPreferAnEnginesErrorMessageOverAnEarlierPackageName() {
        // Given
        String body = "org.gjt.mm.mysql.Driver then ORA-00933: SQL command not properly ended";
        // When
        Optional<Dbms> result = DbErrorSignatures.identify(body);
        // Then
        assertThat(result, is(equalTo(Optional.of(Dbms.ORACLE))));
    }

    @ParameterizedTest
    @NullAndEmptySource
    void shouldNotMatchNullOrEmptyBody(String body) {
        assertThat(DbErrorSignatures.identify(body).isPresent(), is(false));
    }

    @ParameterizedTest
    @MethodSource("fragmentBodies")
    void shouldReportMatchedTextAsFragment(String body, Dbms dbms, String expectedFragment) {
        // When
        Optional<String> result = dbms.findMatchedFragment(body);
        // Then
        assertThat(result, is(equalTo(Optional.of(expectedFragment))));
    }

    static Stream<Arguments> fragmentBodies() {
        return Stream.of(
                Arguments.of(
                        "<html>Error executing statement: near \"'\": syntax error</html>",
                        Dbms.SQLITE,
                        "near \"'\": syntax error"),
                Arguments.of(
                        "<html>Unexpected token: ' in statement [select * from t where a='']</html>",
                        Dbms.HYPERSONIC,
                        "Unexpected token: ' in statement ["),
                // The text as found in the response, not the signature as listed.
                Arguments.of(
                        "<p>you HAVE AN error in your sql SYNTAX</p>",
                        Dbms.MYSQL,
                        "you HAVE AN error in your sql SYNTAX"));
    }

    static Stream<Arguments> scopedEngineBodies() {
        return Stream.of(
                Arguments.of(
                        "You have an error in your SQL syntax",
                        Dbms.MYSQL,
                        Tech.MySQL,
                        Tech.Oracle),
                Arguments.of(
                        "You have an error in your SQL syntax",
                        Dbms.MYSQL,
                        Tech.MariaDB,
                        Tech.Oracle),
                Arguments.of(
                        "ORA-00933: SQL command not properly ended",
                        Dbms.ORACLE,
                        Tech.Oracle,
                        Tech.PostgreSQL),
                Arguments.of("near \"'\": syntax error", Dbms.SQLITE, Tech.SQLite, Tech.MySQL),
                Arguments.of(
                        "Unexpected token: ' in statement [select 1]",
                        Dbms.HYPERSONIC,
                        Tech.HypersonicSQL,
                        Tech.MySQL),
                Arguments.of(
                        "Syntax error: Encountered \"<EOF>\" at line 1",
                        Dbms.DERBY,
                        EngineTechs.DERBY,
                        Tech.MySQL));
    }

    @ParameterizedTest
    @MethodSource("scopedEngineBodies")
    void shouldOnlyIdentifyAnEngineWhenItsTechIsInScope(
            String body, Dbms engine, Tech inScope, Tech otherEngine) {
        // When / Then
        assertThat(
                DbErrorSignatures.identify(body, new TechSet(inScope)),
                is(equalTo(Optional.of(engine))));
        assertThat(
                DbErrorSignatures.identify(body, new TechSet(otherEngine)).isPresent(), is(false));
    }

    @ParameterizedTest
    @MethodSource("errorBodies")
    void shouldIdentifyEveryEngineWhenTheWholeDatabaseGroupIsInScope(String body, Dbms expected) {
        // When
        Optional<Dbms> result = DbErrorSignatures.identify(body, new TechSet(Tech.Db));
        // Then
        assertThat(result, is(equalTo(Optional.of(expected))));
    }

    @Test
    void shouldAlwaysIdentifyGenericSignaturesWhateverIsInScope() {
        // When
        Optional<Dbms> result =
                DbErrorSignatures.identify(
                        "java.sql.SQLException: something broke", new TechSet(Tech.Oracle));
        // Then
        assertThat(result, is(equalTo(Optional.of(Dbms.GENERIC))));
    }

    @Test
    void shouldScopeEnginesToTechWithGenericAlwaysIncluded() {
        // Given
        TechSet mySqlOnly = new TechSet(Tech.MySQL);
        // When
        List<Dbms> result = DbErrorSignatures.inTechScope(mySqlOnly);
        // Then
        assertThat(result, hasItem(Dbms.MYSQL));
        assertThat(result, hasItem(Dbms.GENERIC));
        assertThat(result, not(hasItem(Dbms.ORACLE)));
    }

    @Test
    void shouldReturnEveryEngineWhenScopeIsNull() {
        // When
        List<Dbms> result = DbErrorSignatures.inTechScope(null);
        // Then
        assertThat(result, containsInAnyOrder(Dbms.values()));
    }
}
