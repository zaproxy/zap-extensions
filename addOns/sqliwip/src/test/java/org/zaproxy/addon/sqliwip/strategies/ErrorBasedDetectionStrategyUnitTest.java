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
package org.zaproxy.addon.sqliwip.strategies;

import static fi.iki.elonen.NanoHTTPD.newFixedLengthResponse;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

import fi.iki.elonen.NanoHTTPD;
import fi.iki.elonen.NanoHTTPD.IHTTPSession;
import fi.iki.elonen.NanoHTTPD.Response;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.sqliwip.AbstractSqlInjectionModularScanRuleTest;
import org.zaproxy.addon.sqliwip.SqlInjectionModularScanRule;
import org.zaproxy.zap.model.Tech;
import org.zaproxy.zap.model.TechSet;
import org.zaproxy.zap.testutils.NanoServerHandler;

/**
 * Integration test for {@link ErrorBasedDetectionStrategy}, exercised through the full {@link
 * SqlInjectionModularScanRule} orchestrator against an embedded HTTP server.
 */
class ErrorBasedDetectionStrategyUnitTest extends AbstractSqlInjectionModularScanRuleTest {

    @Test
    void shouldAlertWhenSqlMetacharacterTriggersRealDbError() throws Exception {
        // Given
        String path = "/sqli/error/genuine/";
        nano.addHandler(new GenuineSqlErrorHandler(path, "id"));
        rule.init(getHttpMessage(path + "?id=1"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("id")));
    }

    /**
     * A login page that prints the database exception message verbatim: Derby throws a parse error
     * for a quote and the page shows the message -- a 200, not a 500. A safe suffix is just an
     * unknown username, so it looks like the baseline. Detection here is tautology-free: the quote
     * alone is the whole payload.
     */
    @Test
    void shouldAlertOnLoginPageWithDerbyErrorInBody() throws Exception {
        // Given
        String path = "/sqli/error/login/";
        nano.addHandler(new LoginPageHandler(path, "uid"));
        rule.init(getHttpMessage(path + "?uid=jsmith"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("uid")));
        assertThat(alertsRaised.get(0).getAttack(), is(equalTo("'")));
    }

    @Test
    void shouldNotAlertWhenPageErrorsOnAnyMalformedInput() throws Exception {
        // Given: a honeypot -- it returns a SQL-error-shaped response for ANY
        // value other than the exact expected one, not specifically because of SQL
        // metacharacters. A naive error-signature match (with no control-value re-check) would
        // false-positive on this.
        String path = "/sqli/error/honeypot/";
        nano.addHandler(new HoneypotHandler(path, "id", "1"));
        rule.init(getHttpMessage(path + "?id=1"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    /**
     * An input-validation trap: the page 500s on any SQL metacharacter because of input validation,
     * answering with a generic exception that never mentions the database. The bare-500 heuristic
     * must not treat that as injection.
     */
    @Test
    void shouldNotAlertWhenPage500sWithoutDbErrorText() throws Exception {
        // Given
        String path = "/sqli/error/no-db-text-500/";
        nano.addHandler(new InputValidation500Handler(path, "id"));
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldNotAlertOnOrdinaryPage() throws Exception {
        // Given
        String path = "/sqli/error/none/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        return newFixedLengthResponse("Some ordinary content");
                    }
                });
        rule.init(getHttpMessage(path + "?id=1"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    /**
     * Canned error shape: any SQL-shaped value gets the same fixed {@code java.sql.SQLException}
     * string back, regardless of what the value was. The signature is real (it matches {@code
     * Dbms.GENERIC}), but the text is payload-independent, so two different probes produce
     * byte-identical error bodies -- a canned rejection, not an engine complaining about a specific
     * query.
     */
    @Test
    void shouldNotAlertWhenGenericSignatureIsIdenticalForDifferentProbes() throws Exception {
        // Given
        String path = "/sqli/error/canned-generic/";
        nano.addHandler(new CannedGenericErrorHandler(path, "id"));
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldAlertOnNumericParameterThatErrorsOnNonNumericInput() throws Exception {
        // Given
        String path = "/sqli/error/numeric/";
        nano.addHandler(new NumericSqlErrorHandler(path, "id"));
        rule.init(getHttpMessage(path + "?id=1"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("id")));
    }

    @Test
    void shouldAlertOnUnquotedDateThatOnlyFailsOnABareSemicolon() throws Exception {
        // Given
        String path = "/sqli/error/date/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "d");
                        if (";".equals(value)) {
                            return newFixedLengthResponse(
                                    Response.Status.INTERNAL_ERROR,
                                    NanoHTTPD.MIME_HTML,
                                    "You have an error in your SQL syntax near ''");
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?d=2010-02-02"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getAttack(), is(equalTo(";")));
    }

    @Test
    void shouldNotSendAppendedProbesThatAreValidSql() throws Exception {
        // Given
        String path = "/sqli/error/numeric-recording/";
        List<String> values = new ArrayList<>();
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        values.add(getFirstParamValue(session, "id"));
                        return newFixedLengthResponse("Some ordinary content");
                    }
                });
        rule.init(getHttpMessage(path + "?id=1"), parent);

        // When
        rule.scan();

        // Then
        assertThat(values.contains(";"), is(true));
        assertThat(values.contains("1;"), is(false));
        assertThat(values.contains("1 OR NULL"), is(false));
        assertThat(values.contains("1 AND NULL"), is(false));
    }

    @Test
    void shouldNotAlertWhenGenericSignatureOnAppendedProbeIsCanned() throws Exception {
        // Given
        String path = "/sqli/error/canned-appended/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.length() > 1 && value.matches(".*['\"].*")) {
                            return newFixedLengthResponse(
                                    Response.Status.INTERNAL_ERROR,
                                    NanoHTTPD.MIME_HTML,
                                    "java.sql.SQLException: Invalid Input for SQL");
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldNotAlertOnCannedGenericErrorWithVolatileContentElsewhereInThePage()
            throws Exception {
        // Given
        String path = "/sqli/error/canned-volatile/";
        AtomicInteger counter = new AtomicInteger();
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.matches(".*['\"].*")) {
                            return newFixedLengthResponse(
                                    Response.Status.INTERNAL_ERROR,
                                    NanoHTTPD.MIME_HTML,
                                    "<input type=hidden name=csrf value=%d>%s%s"
                                            .formatted(
                                                    counter.incrementAndGet(),
                                                    " ".repeat(300),
                                                    "java.sql.SQLException: Invalid Input for SQL"));
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldNotAlertOnCannedGenericErrorWhenOriginalValueIsEmpty() throws Exception {
        // Given
        String path = "/sqli/error/canned-generic-empty/";
        nano.addHandler(new CannedGenericErrorHandler(path, "id"));
        rule.init(getHttpMessage(path + "?id="), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldNotRepeatARequestWhenOriginalValueIsEmpty() throws Exception {
        // Given
        String path = "/sqli/error/recording/";
        List<String> values = new ArrayList<>();
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        values.add(getFirstParamValue(session, "id"));
                        return newFixedLengthResponse("Some ordinary content");
                    }
                });
        rule.init(getHttpMessage(path + "?id="), parent);

        // When
        rule.scan();

        // Then
        assertThat(values, hasSize(new HashSet<>(values).size()));
        assertThat(alertsRaised, is(empty()));
    }

    /**
     * The same GENERIC family, but a genuine failure: the message quotes the offending input, so
     * the bare probe ({@code '}) and the appended probe ({@code test'}) produce different bodies.
     * The payload-dependence check must not swallow this.
     */
    @Test
    void shouldAlertWhenGenericSignatureDiffersAcrossProbes() throws Exception {
        // Given
        String path = "/sqli/error/echoing-generic/";
        nano.addHandler(new EchoingGenericErrorHandler(path, "id"));
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("id")));
    }

    /**
     * Errors the way an engine does when a number is compared unquoted: anything that is not an
     * arithmetic expression, including a word glued to the number, is a syntax error.
     */
    private static class NumericSqlErrorHandler extends NanoServerHandler {

        private final String param;

        NumericSqlErrorHandler(String path, String param) {
            super(path);
            this.param = param;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (value != null && !value.matches("\\d+(-\\d+)?")) {
                return newFixedLengthResponse(
                        Response.Status.INTERNAL_ERROR,
                        NanoHTTPD.MIME_HTML,
                        "ORA-00933: SQL command not properly ended");
            }
            return newFixedLengthResponse("Some ordinary content for " + value);
        }
    }

    /** Errors with a MySQL-shaped message only when the parameter contains a SQL metacharacter. */
    private static class GenuineSqlErrorHandler extends NanoServerHandler {

        private final String param;

        GenuineSqlErrorHandler(String path, String param) {
            super(path);
            this.param = param;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (value != null && (value.contains("'") || value.contains("\""))) {
                return newFixedLengthResponse(
                        Response.Status.INTERNAL_ERROR,
                        NanoHTTPD.MIME_HTML,
                        "Warning: You have an error in your SQL syntax near '" + value + "'");
            }
            return newFixedLengthResponse("Some ordinary content for " + value);
        }
    }

    /**
     * Mimics a login page: Derby's error text is printed into the body of a normal 200 login page,
     * and anything without a metacharacter (including a safe suffix) just fails login.
     */
    private static class LoginPageHandler extends NanoServerHandler {

        private static final String LOGIN_FAILED =
                """
                Login Failed: We&#39;re sorry, but this username or password was not found in our \
                system. Please try again.""";

        private static final String DERBY_ERROR =
                "Syntax error: Encountered &quot;&lt;EOF&gt;&quot; at line 1, column 79.";

        private final String param;

        LoginPageHandler(String path, String param) {
            super(path);
            this.param = param;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            boolean metacharacter = value != null && value.contains("'");
            return newFixedLengthResponse(loginPage(metacharacter ? DERBY_ERROR : LOGIN_FAILED));
        }

        private static String loginPage(String message) {
            return """
                    <!DOCTYPE html><html><head><title>Example Bank</title></head><body>
                    <div id="header"><h1>Example Bank</h1><ul id="nav">
                    <li><a href="index.jsp">Home</a></li>
                    <li><a href="login.jsp">Login</a></li>
                    <li><a href="search.jsp">Search</a></li>
                    <li><a href="feedback.jsp">Feedback</a></li></ul></div>
                    <div id="wrapper" style="width: 99%%;">
                    <div id="toc"><h2>Online Banking</h2><p>Example Bank is a fictitious
                    online banking application, hosted to demonstrate application security
                    testing tools. Use the form below to sign in to your account and view your
                    balances, transfer funds and pay bills.</p></div>
                    <h1>Online Banking Login</h1>
                    <p><span id="_ctl0__ctl0_Content_Main_message" style="color:#FF0066;\
                    font-size:12pt;font-weight:bold;">%s</span></p>
                    <form action="doLogin" method="post" name="login" id="login">
                    <table><tr><td>Username:</td><td><input type="text" id="uid"
                    name="uid" value="" style="width: 150px;"></td></tr>
                    <tr><td>Password:</td><td><input type="password" id="passw"
                    name="passw" style="width: 150px;"></td></tr>
                    <tr><td></td><td><input type="submit" name="btnSubmit"
                    value="Login"></td></tr></table></form></div>
                    <div id="footer"><p>Example Bank is a demonstration application and is not
                    connected to any real bank. All accounts, balances and transactions shown
                    are fictitious.</p></div>
                    <script type="text/javascript">function setfocus() {
                    if (document.login.uid.value=="") {document.login.uid.focus();} else
                    {document.login.passw.focus();}}</script></body></html>
                    """
                    .formatted(message);
        }
    }

    /** Errors with a MySQL-shaped message for any value that isn't exactly the expected one. */
    private static class HoneypotHandler extends NanoServerHandler {

        private final String param;
        private final String expectedValue;

        HoneypotHandler(String path, String param, String expectedValue) {
            super(path);
            this.param = param;
            this.expectedValue = expectedValue;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (expectedValue.equals(value)) {
                return newFixedLengthResponse("Some ordinary content for " + value);
            }
            return newFixedLengthResponse(
                    Response.Status.INTERNAL_ERROR,
                    NanoHTTPD.MIME_HTML,
                    "Warning: You have an error in your SQL syntax near '" + value + "'");
        }
    }

    /** An application-server banner is not database content: Oracle WebLogic's name must not do. */
    @Test
    void shouldNotAlertWhenPage500sWithOnlyAnApplicationServerNamedOracle() throws Exception {
        // Given
        String path = "/sqli/error/weblogic-500/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.contains("'")) {
                            return newFixedLengthResponse(
                                    Response.Status.INTERNAL_ERROR,
                                    NanoHTTPD.MIME_HTML,
                                    """
                                    <html><body>Oracle WebLogic Server: the request could not be \
                                    processed (db2f3a9c)</body></html>""");
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldAlertWhenPage500sWithDatabaseErrorCode() throws Exception {
        // Given
        String path = "/sqli/error/ora-500/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.contains("'")) {
                            return newFixedLengthResponse(
                                    Response.Status.INTERNAL_ERROR,
                                    NanoHTTPD.MIME_HTML,
                                    """
                                    <html><body>Request failed: ORA-01756 in statement\
                                    </body></html>""");
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
    }

    @Test
    void shouldNotAlertWhenADriverPackageAloneIsTheSameForDifferentProbes() throws Exception {
        // Given
        String path = "/sqli/error/package-canned/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.contains("'")) {
                            return newFixedLengthResponse(
                                    "org.postgresql.util.PSQLException: Connection refused");
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldAlertWhenADriverPackageChangesWithTheProbe() throws Exception {
        // Given
        String path = "/sqli/error/package-varies/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.contains("'")) {
                            return newFixedLengthResponse(
                                    "org.postgresql.util.PSQLException: bad value " + value);
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
    }

    @Test
    void shouldNotAlertWhenPage500sWithAnEngineCodeOutOfScope() throws Exception {
        // Given
        String path = "/sqli/error/ora-500-out-of-scope/";
        nano.addHandler(new Quote500Handler(path, "ORA-01756 in statement"));
        rule.setTechSet(new TechSet(Tech.MySQL));
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldNotAlertWhenPage500sOnlyMentionsSql() throws Exception {
        // Given
        String path = "/sqli/error/sql-word-500/";
        nano.addHandler(new Quote500Handler(path, "Powered by SQL Reports, JDBC pool v2"));
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    /** Answers 500 with the given text whenever the value has a quote. */
    private static class Quote500Handler extends NanoServerHandler {

        private final String text;

        Quote500Handler(String path, String text) {
            super(path);
            this.text = text;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, "id");
            if (value != null && value.contains("'")) {
                return newFixedLengthResponse(
                        Response.Status.INTERNAL_ERROR,
                        NanoHTTPD.MIME_HTML,
                        "<html><body>" + text + "</body></html>");
            }
            return newFixedLengthResponse("Some ordinary content for " + value);
        }
    }

    /**
     * PDO prints {@code SQLSTATE[HY000]} for any driver and for failures that are not about the
     * query at all. One fixed message for every quote, whatever surrounds it, says nothing about
     * what the query did.
     */
    @Test
    void shouldNotAlertOnCannedPdoGeneralErrorForAnyQuote() throws Exception {
        // Given
        String path = "/sqli/error/pdo-canned/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.contains("'")) {
                            return newFixedLengthResponse(
                                    Response.Status.OK,
                                    NanoHTTPD.MIME_HTML,
                                    "SQLSTATE[HY000]: General error");
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldAlertOnPdoGeneralErrorThatDependsOnTheValueAndNotLabelItOracle() throws Exception {
        // Given
        String path = "/sqli/error/pdo-dependent/";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String value = getFirstParamValue(session, "id");
                        if (value != null && value.contains("'")) {
                            return newFixedLengthResponse(
                                    Response.Status.OK,
                                    NanoHTTPD.MIME_HTML,
                                    "SQLSTATE[HY000]: General error near " + value);
                        }
                        return newFixedLengthResponse("Some ordinary content for " + value);
                    }
                });
        rule.init(getHttpMessage(path + "?id=test"), parent);

        // When
        rule.scan();

        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getEvidence(), is(equalTo("SQLSTATE[HY")));
        assertThat(
                alertsRaised.get(0).getOtherInfo(), is(equalTo("Likely RDBMS: Generic SQL RDBMS")));
    }

    /**
     * 500s with a generic, database-silent error whenever the value contains a SQL metacharacter.
     */
    private static class InputValidation500Handler extends NanoServerHandler {

        private final String param;

        InputValidation500Handler(String path, String param) {
            super(path);
            this.param = param;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (value != null
                    && (value.contains("'") || value.contains("\"") || value.contains(";"))) {
                return newFixedLengthResponse(
                        Response.Status.INTERNAL_ERROR,
                        NanoHTTPD.MIME_HTML,
                        """
                        <html><body><h1>HTTP Status 500</h1><p>Exception details: \
                        java.lang.Exception: Invalid Input</p></body></html>""");
            }
            return newFixedLengthResponse("Some ordinary content for " + value);
        }
    }

    /**
     * Answers any SQL-shaped value with one fixed {@code java.sql.SQLException} string -- the
     * canned-error trap. The text never varies with the input.
     */
    private static class CannedGenericErrorHandler extends NanoServerHandler {

        private final String param;

        CannedGenericErrorHandler(String path, String param) {
            super(path);
            this.param = param;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (value != null
                    && (value.contains("'") || value.contains("\"") || value.contains(";"))) {
                return newFixedLengthResponse(
                        Response.Status.INTERNAL_ERROR,
                        NanoHTTPD.MIME_HTML,
                        "java.sql.SQLException: Invalid Input for SQL");
            }
            return newFixedLengthResponse("Some ordinary content for " + value);
        }
    }

    /**
     * A GENERIC-shaped failure that quotes the offending input in its message, so the response
     * changes when the probe's surrounding value changes.
     */
    private static class EchoingGenericErrorHandler extends NanoServerHandler {

        private final String param;

        EchoingGenericErrorHandler(String path, String param) {
            super(path);
            this.param = param;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (value != null && (value.contains("'") || value.contains("\""))) {
                return newFixedLengthResponse(
                        Response.Status.INTERNAL_ERROR,
                        NanoHTTPD.MIME_HTML,
                        "java.sql.SQLException: invalid query near '" + value + "'");
            }
            return newFixedLengthResponse("Some ordinary content for " + value);
        }
    }
}
