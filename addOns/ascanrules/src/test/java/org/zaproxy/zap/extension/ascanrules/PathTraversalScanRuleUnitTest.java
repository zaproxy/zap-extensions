/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2017 The ZAP Development Team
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
package org.zaproxy.zap.extension.ascanrules;

import static fi.iki.elonen.NanoHTTPD.newFixedLengthResponse;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

import fi.iki.elonen.NanoHTTPD;
import fi.iki.elonen.NanoHTTPD.IHTTPSession;
import fi.iki.elonen.NanoHTTPD.Response;
import fi.iki.elonen.NanoHTTPD.Response.Status;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.apache.commons.lang3.ArrayUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.core.scanner.Plugin.AttackStrength;
import org.parosproxy.paros.core.scanner.ScannerParam;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.zap.model.Tech;
import org.zaproxy.zap.testutils.NanoServerHandler;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link PathTraversalScanRule}. */
class PathTraversalScanRuleUnitTest extends ActiveScannerTest<PathTraversalScanRule> {

    @Override
    protected int getRecommendMaxNumberMessagesPerParam(AttackStrength strength) {
        int recommendMax = super.getRecommendMaxNumberMessagesPerParam(strength);
        switch (strength) {
            case LOW:
                return recommendMax + 4;
            case MEDIUM:
            default:
                return recommendMax + 6;
            case HIGH:
                return recommendMax + 7;
            case INSANE:
                return recommendMax + 9;
        }
    }

    @Override
    protected PathTraversalScanRule createScanner() {
        PathTraversalScanRule scanner = new PathTraversalScanRule();
        scanner.setConfig(new ZapXmlConfiguration());
        return scanner;
    }

    @Test
    void shouldReturnExpectedMappings() {
        // Given / When
        int cwe = rule.getCweId();
        int wasc = rule.getWascId();
        Map<String, String> tags = rule.getAlertTags();
        // Then
        assertThat(cwe, is(equalTo(22)));
        assertThat(wasc, is(equalTo(33)));
        assertThat(tags.size(), is(equalTo(12)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2021_A01_BROKEN_AC.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2017_A05_BROKEN_AC.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.WSTG_V42_ATHZ_01_DIR_TRAVERSAL.getTag()),
                is(equalTo(true)));
        assertThat(tags.containsKey(CommonAlertTag.HIPAA.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(CommonAlertTag.PCI_DSS.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.DEV_STD.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.DEV_FULL.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.QA_STD.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.QA_FULL.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.SEQUENCE.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.PENTEST.getTag()), is(equalTo(true)));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2021_A01_BROKEN_AC.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2021_A01_BROKEN_AC.getValue())));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2017_A05_BROKEN_AC.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2017_A05_BROKEN_AC.getValue())));
        assertThat(
                tags.get(CommonAlertTag.WSTG_V42_ATHZ_01_DIR_TRAVERSAL.getTag()),
                is(equalTo(CommonAlertTag.WSTG_V42_ATHZ_01_DIR_TRAVERSAL.getValue())));
    }

    @Test
    void shouldReturnExpectedExampleAlert() {
        // Given / When
        List<Alert> alerts = rule.getExampleAlerts();
        // Then
        assertThat(alerts.size(), is(equalTo(5)));
        Alert alert1 = alerts.get(0);
        assertThat(alert1.getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alert1.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert1.getAlertRef(), is(equalTo("6-1")));
        assertThat(alert1.getEvidence(), is(equalTo("[drivers]")));
        assertThat(alert1.getOtherInfo(), is(emptyString()));
        Alert alert2 = alerts.get(1);
        assertThat(alert2.getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alert2.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert2.getAlertRef(), is(equalTo("6-2")));
        assertThat(alert2.getEvidence(), is(equalTo("root:x:0:0")));
        assertThat(alert2.getOtherInfo(), is(emptyString()));
        Alert alert3 = alerts.get(2);
        assertThat(alert3.getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alert3.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert3.getAlertRef(), is(equalTo("6-3")));
        assertThat(alert3.getEvidence(), is(equalTo("Windows")));
        assertThat(
                alert3.getOtherInfo(),
                is(
                        equalTo(
                                "While the evidence field indicates Windows, the rule actually checked that the response contains matches for all of the following: Windows, Program Files.")));
        Alert alert4 = alerts.get(3);
        assertThat(alert4.getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alert4.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert4.getAlertRef(), is(equalTo("6-4")));
        assertThat(alert4.getEvidence(), is(equalTo("</web-app>")));
        assertThat(alert4.getOtherInfo(), is(emptyString()));
        Alert alert5 = alerts.get(4);
        assertThat(alert5.getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alert5.getConfidence(), is(equalTo(Alert.CONFIDENCE_LOW)));
        assertThat(alert5.getAlertRef(), is(equalTo("6-5")));
        assertThat(alert5.getEvidence(), is(equalTo("HTTP/1.1 200 OK")));
        assertThat(alert5.getOtherInfo(), is(not(emptyString())));
    }

    @Test
    void shouldNotAlertIfAttackResponseDoesNotListDirectories() throws Exception {
        // Given
        rule.init(getHttpMessage("/?p=v"), parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(1)));
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldAlertIfAttackResponseListsWindowsDirectories() throws Exception {
        // Given
        nano.addHandler(new ListWinDirsOnAttack("/", "p", "c:/"));
        rule.init(getHttpMessage("/?p=v"), parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(1)));
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getEvidence(), is(equalTo("Windows")));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("p")));
        assertThat(alertsRaised.get(0).getAttack(), is(equalTo("c:/")));
        assertThat(alertsRaised.get(0).getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alertsRaised.get(0).getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(
                alertsRaised.get(0).getOtherInfo(),
                is(
                        equalTo(
                                "While the evidence field indicates Windows, the rule actually "
                                        + "checked that the response contains matches for all of the "
                                        + "following: Windows, Program Files.")));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("6-3")));
    }

    @Test
    void shouldAlertIfAttackResponseListsLinuxDirectories() throws Exception {
        // Given
        nano.addHandler(new ListLinuxDirsOnAttack("/", "p", "/"));
        rule.init(getHttpMessage("/?p=v"), parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(1)));
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getEvidence(), is(equalTo("etc")));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("p")));
        assertThat(alertsRaised.get(0).getAttack(), is(equalTo("/")));
        assertThat(alertsRaised.get(0).getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alertsRaised.get(0).getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(
                alertsRaised.get(0).getOtherInfo(),
                is(
                        equalTo(
                                "While the evidence field indicates etc, the rule actually "
                                        + "checked that the response contains matches for all of the "
                                        + "following: proc, etc, boot, tmp, home.")));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("6-3")));
    }

    @Test
    void shouldAlertIfAttackResponseListsLinuxDirectoriesInPlainText() throws Exception {
        // Given
        nano.addHandler(new ListLinuxDirsOnAttackPlainText("/", "p", "/"));
        rule.init(getHttpMessage("/?p=v"), parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(1)));
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getEvidence(), is(equalTo("etc")));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("p")));
        assertThat(alertsRaised.get(0).getAttack(), is(equalTo("/")));
        assertThat(alertsRaised.get(0).getRisk(), is(equalTo(Alert.RISK_HIGH)));
        assertThat(alertsRaised.get(0).getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(
                alertsRaised.get(0).getOtherInfo(),
                is(
                        equalTo(
                                "While the evidence field indicates etc, the rule actually "
                                        + "checked that the response contains matches for all of the "
                                        + "following: proc, etc, boot, tmp, home.")));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("6-3")));
    }

    @Test
    void shouldNotAlertIfAttackResponseListsHasFalsePositivePattern() throws Exception {
        // Given
        nano.addHandler(new ListFalsePositiveDirsOnAttack("/", "p", "/"));
        rule.init(getHttpMessage("/?p=v"), parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(1)));
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldNotAlertIfAttackResponseListsBogusLinuxDirectories() throws Exception {
        // Given
        nano.addHandler(new ListBogusLinuxDirsOnAttack("/", "p", "/"));
        rule.init(getHttpMessage("/?p=v"), parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldNotAlertIfLocalFilePathTraversalDoesNotExist() throws Exception {
        // Given
        nano.addHandler(new LocalFileHandler("/", "p", ""));
        rule.init(getHttpMessage("/?p"), parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(1)));
        assertThat(alertsRaised, hasSize(0));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "&lt;/web-app&gt;",
                "&#60;/web-app&#62;",
                "&#x3C;&#x2F;web-app&#x3E;",
                "</web-app>"
            })
    void shouldUseEvidenceAsInRawHtmlResponse(String webAppEndTag) throws Exception {
        // Given
        nano.addHandler(
                new NanoServerHandler("/") {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        return getFirstParamValue(session, "p").contains("WEB-INF")
                                ? newFixedLengthResponse(
                                        Status.OK,
                                        NanoHTTPD.MIME_HTML,
                                        "<html><body><pre>&lt;web-app&gt;"
                                                + webAppEndTag
                                                + "</pre></body></html>")
                                : newFixedLengthResponse(
                                        Status.NOT_FOUND, NanoHTTPD.MIME_HTML, "Not Found");
                    }
                });
        rule.init(getHttpMessage("/?p=v"), parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("6-4")));
        assertThat(alertsRaised.get(0).getEvidence(), is(equalTo(webAppEndTag)));
        assertThat(
                alertsRaised.get(0).getMessage().getResponseBody().toString(),
                containsString(alertsRaised.get(0).getEvidence()));
    }

    @Test
    void shouldNotAlertIfOriginalResponseAlreadyContainsTheEvidence() throws Exception {
        // Given
        String filePath = "/static-file";
        String fileContent = ListWinDirsOnAttack.DIRS_LISTING;
        nano.addHandler(
                new NanoServerHandler(filePath) {

                    @Override
                    protected Response serve(IHTTPSession session) {
                        return newFixedLengthResponse(
                                Response.Status.OK, NanoHTTPD.MIME_HTML, fileContent);
                    }
                });
        rule.init(getHttpMessage("GET", filePath, fileContent), parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldRaiseAlertIfResponseHasPasswdFileContentAndPayloadIsNullByteBased()
            throws HttpMalformedHeaderException {
        // Given
        NullByteVulnerableServerHandler vulnServerHandler =
                new NullByteVulnerableServerHandler("/", "p", Tech.Linux);
        nano.addHandler(vulnServerHandler);
        rule.init(getHttpMessage("/?p=a"), parent);
        rule.setAttackStrength(AttackStrength.INSANE);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("6-2")));
        assertThat(alertsRaised.get(0).getOtherInfo(), is(emptyString()));
    }

    @Test
    void shouldRaiseAlertIfResponseHasSystemINIFileContentAndPayloadIsNullByteBased()
            throws HttpMalformedHeaderException {
        // Given
        NullByteVulnerableServerHandler vulnServerHandler =
                new NullByteVulnerableServerHandler("/", "p", Tech.Windows);
        nano.addHandler(vulnServerHandler);
        rule.init(getHttpMessage("/?p=a"), parent);
        rule.setAttackStrength(AttackStrength.INSANE);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("6-1")));
        assertThat(alertsRaised.get(0).getOtherInfo(), is(emptyString()));
    }

    @Test
    void shouldAlertOnCheckFiveAtLowThresholdUnderValidConditions()
            throws HttpMalformedHeaderException {
        // Given
        String path = "/file.ext";
        HttpMessage msg = getHttpMessage(path + "?p=a");
        rule.init(msg, parent);
        nano.addHandler(new Check5Handler(path, "p", Check5Handler.GENERIC_CONTENT, true));
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getConfidence(), is(equalTo(Alert.CONFIDENCE_LOW)));
        Alert alert = alertsRaised.get(0);
        assertThat(alert.getAlertRef(), is(equalTo("6-5")));
        assertThat(alert.getAttack(), is(equalTo("file.ext")));
        assertThat(alert.getEvidence(), is(equalTo("HTTP/1.1 200 OK")));
        assertThat(
                alert.getOtherInfo(),
                matchesPattern(
                        Pattern.quote(
                                        "The URL file name [file.ext] was used as the parameter value and the response had a 200 status code, with no \"Error\" or \"Exception\" text in the body. A request using the non-existent value [thishouldnotexistandhopefullyitwillnot] returned status code 200, with the response body containing [Error].\nA request using the similar but non-existent value [")
                                + "[a-z]{4}\\.ext"
                                + Pattern.quote(
                                        "] returned status code 200, with the response body containing [Error].\nThis suggests the parameter may be used as a file name, but no file contents were matched, so this should be verified manually.")));
    }

    @Test
    void shouldIncludeEvidenceAndOtherInfoOnCheckFiveWhenNonExistentFileReturnsNotFound()
            throws HttpMalformedHeaderException {
        // Given
        String path = "/download/report.pdf";
        HttpMessage msg = getHttpMessage(path + "?file=summary.pdf");
        nano.addHandler(new FileDownloadHandler(path, "file", "report.pdf"));
        rule.init(msg, parent);
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertThat(alert.getAlertRef(), is(equalTo("6-5")));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_LOW)));
        assertThat(alert.getParam(), is(equalTo("file")));
        assertThat(alert.getAttack(), is(equalTo("report.pdf")));
        assertThat(alert.getEvidence(), is(equalTo("HTTP/1.1 200 OK")));
        assertThat(
                alert.getOtherInfo(),
                matchesPattern(
                        Pattern.quote(
                                        "The URL file name [report.pdf] was used as the parameter value and the response had a 200 status code, with no \"Error\" or \"Exception\" text in the body. A request using the non-existent value [thishouldnotexistandhopefullyitwillnot] returned status code 404.\nA request using the similar but non-existent value [")
                                + "[a-z]{6}\\.pdf"
                                + Pattern.quote(
                                        "] returned status code 404.\nThis suggests the parameter may be used as a file name, but no file contents were matched, so this should be verified manually.")));
    }

    @ParameterizedTest
    @EnumSource(
            value = Plugin.AlertThreshold.class,
            names = {"MEDIUM", "HIGH"})
    void shouldNotRunCheckFiveAboveLowThresholdUnderValidConditions(AlertThreshold alertThreshold)
            throws HttpMalformedHeaderException {
        // Given
        String path = "/file.ext";
        HttpMessage msg = getHttpMessage(path + "?p=a");
        rule.init(msg, parent);
        nano.addHandler(new Check5Handler(path, "p", Check5Handler.GENERIC_CONTENT, true));
        rule.setAlertThreshold(alertThreshold);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
        assertThat(httpMessagesSent, hasSize(greaterThan(0)));
        assertThat(
                httpMessagesSent.stream()
                        .map(m -> m.getRequestHeader().getURI().getEscapedQuery())
                        .filter(q -> q.contains("thishouldnotexistandhopefullyitwillnot"))
                        .count(),
                is(equalTo(0L)));
    }

    @Test
    void shouldNotAlertOnCheckFiveAtLowThresholdUnderInvalidInitialConditions()
            throws HttpMalformedHeaderException {
        // Given
        String path = "/file.ext";
        HttpMessage msg = getHttpMessage(path + "?p=a");
        rule.init(msg, parent);
        nano.addHandler(new Check5Handler(path, "p", Check5Handler.GENERIC_CONTENT, false));
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @ParameterizedTest
    @ValueSource(strings = {"error", "Error"})
    void shouldNotAlertOnCheckFiveAtLowThresholdUnderInvalidConditions(String errorText)
            throws HttpMalformedHeaderException {
        // Given
        String path = "/file.ext";
        HttpMessage msg = getHttpMessage(path + "?p=a");
        rule.init(msg, parent);
        nano.addHandler(new Check5Handler(path, "p", errorText, true));
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldNotAlertOnCheckFiveForRestEndpointWithNumericIdPathSegments()
            throws HttpMalformedHeaderException {
        // Given
        HttpMessage msg = getHttpMessage("/api/county/31003/business-line/10004");
        nano.addHandler(new RestNumericIdHandler("/api/"));
        scannerParam.setTargetParamsInjectable(ScannerParam.TARGET_URLPATH);
        rule.init(msg, parent);
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        rule.scan();
        // Then
        // Check 5 swaps the URL "filename" (10004) into the county ID segment (31003). The API
        // accepts any numeric ID so returns a 200 with normal business JSON - no traversal.
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldAlertOnCheckFiveWithoutSimilarValueIfFileNameHasNoAlphanumerics()
            throws HttpMalformedHeaderException {
        // Given
        String path = "/-";
        HttpMessage msg = getHttpMessage(path + "?p=a");
        nano.addHandler(new Check5Handler(path, "p", Check5Handler.GENERIC_CONTENT, true));
        rule.init(msg, parent);
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertThat(alert.getAlertRef(), is(equalTo("6-5")));
        assertThat(alert.getAttack(), is(equalTo("-")));
        assertThat(
                alert.getOtherInfo(),
                is(
                        equalTo(
                                "The URL file name [-] was used as the parameter value and the response had a 200 status code, with no \"Error\" or \"Exception\" text in the body. A request using the non-existent value [thishouldnotexistandhopefullyitwillnot] returned status code 200, with the response body containing [Error].\nThis suggests the parameter may be used as a file name, but no file contents were matched, so this should be verified manually.")));
    }

    @Test
    void shouldNotAlertOnCheckFiveIfSimilarValueAlsoAccepted() throws HttpMalformedHeaderException {
        // Given
        String path = "/view/page.php";
        HttpMessage msg = getHttpMessage(path + "?id=a");
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        // Accepts any lowercase name with a .php extension
                        return getFirstParamValue(session, "id").matches("[/\\\\]?[a-z]+\\.php")
                                ? newFixedLengthResponse("<html>Some page</html>")
                                : newFixedLengthResponse(Status.NOT_FOUND, NanoHTTPD.MIME_HTML, "");
                    }
                });
        rule.init(msg, parent);
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
        assertThat(
                httpMessagesSent.stream()
                        .map(m -> m.getRequestHeader().getURI().getEscapedQuery())
                        .filter(q -> q.matches("id=[a-z]{4}\\.php") && !q.equals("id=page.php"))
                        .count(),
                is(equalTo(1L)));
    }

    @ParameterizedTest
    @CsvSource({
        "10004, '\\d{5}'",
        "file.ext, '[a-z]{4}\\.ext'",
        "Report-2024.PDF, '[A-Z][a-z]{5}-\\d{4}\\.PDF'",
        ".htaccess, '\\.[a-z]{8}'",
        "a_b.tar.gz, '[a-z]_[a-z]\\.[a-z]{3}\\.gz'"
    })
    void shouldCreateSimilarValueWithSameShape(String value, String expectedPattern) {
        // Given
        Random random = new Random(1);
        // When
        String similar = PathTraversalScanRule.createSimilarValue(value, random);
        // Then
        assertThat(similar, matchesPattern(expectedPattern));
        assertThat(similar, is(not(equalTo(value))));
    }

    @ParameterizedTest
    @ValueSource(strings = {"-", "_.txt", "~~~"})
    void shouldNotCreateSimilarValueWithoutAlphanumericsToReplace(String value) {
        // Given / When
        String similar = PathTraversalScanRule.createSimilarValue(value, new Random(1));
        // Then
        assertThat(similar, is(nullValue()));
    }

    @ParameterizedTest
    @CsvSource({
        // Windows will always happen before ignoring Linux, if only Linux pre-check matches
        "foo etc root tmp bin boot dev home mnt opt proc bar, 12",
        "foo Program Files Users Windows bar, 12",
        "foo etc root tmp bin boot dev home mnt opt proc Program Files Users Windows bar, 10"
    })
    void shouldSkipDirChecksIfResponseHasDirEvidenceToStartWith(String content, int expected)
            throws Exception {
        // Given
        HttpMessage msg = getHttpMessage("/?p=v");
        msg.setResponseBody(content);
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(equalTo(expected)));
    }

    private static Stream<Arguments> handlersProvider() {
        return Stream.of(
                // List Linux dirs on attack, but skip windiws payloads since it has windows
                // evidence to start with
                Arguments.of(
                        new ListLinuxDirsOnAttack("/", "p", "/"),
                        "foo Program Files Users Windows bar",
                        List.of(
                                "c:/",
                                "c:\\",
                                "..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\",
                                "\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\",
                                "file:///c:/",
                                "file:///c:\\",
                                "file:\\\\\\c:\\",
                                "file:\\\\\\c:/",
                                "file:\\\\\\",
                                "d:\\",
                                "d:/",
                                "file:///d:/",
                                "file:///d:\\",
                                "file:\\\\\\d:\\",
                                "file:\\\\\\d:/")),
                // List win dirs on attack, but skip linux payloads since it has linux
                // evidence to start with
                Arguments.of(
                        new ListWinDirsOnAttack("/", "p", "c:/"),
                        "foo etc root tmp bin boot dev home mnt opt proc bar",
                        List.of(
                                "/",
                                "../../../../../../../../../../../../../../../../",
                                "/../../../../../../../../../../../../../../../../",
                                "file:///")));
    }

    @ParameterizedTest
    @MethodSource("handlersProvider")
    void shouldNotSkipIfGoodCandidateForOnlyOneTech(
            NanoServerHandler handler, String baseBody, List<String> skippedPayloads)
            throws Exception {
        // Given
        nano.addHandler(handler);
        HttpMessage msg = getHttpMessage("/?p=v");
        msg.setResponseBody(baseBody);
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertSkippedPayloadsNotUsed(httpMessagesSent, skippedPayloads);
        assertThat(alertsRaised, hasSize(equalTo(1)));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("6-3")));
    }

    private static void assertSkippedPayloadsNotUsed(
            List<HttpMessage> httpMessagesSent, List<String> skippedPayloads) {
        for (HttpMessage m : httpMessagesSent) {
            String paramVal = m.getUrlParams().first().getValue();
            for (String payload : skippedPayloads) {
                assertThat(paramVal.equals(payload), is(equalTo(false)));
            }
        }
    }

    private abstract static class ListDirsOnAttack extends NanoServerHandler {

        private final String param;
        private final String attack;

        public ListDirsOnAttack(String path, String param, String attack) {
            super(path);

            this.param = param;
            this.attack = attack;
        }

        protected abstract String getDirs();

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (attack.equals(value)) {
                return newFixedLengthResponse(Response.Status.OK, NanoHTTPD.MIME_HTML, getDirs());
            }
            return newFixedLengthResponse(
                    Response.Status.NOT_FOUND, NanoHTTPD.MIME_HTML, "404 Not Found");
        }
    }

    private static class ListWinDirsOnAttack extends ListDirsOnAttack {

        private static final String DIRS_LISTING =
                "<td><a href=\"Windows/\">Windows</a></td>"
                        + "<td><a href=\"Program Files/\">Program Files</a></td>";

        public ListWinDirsOnAttack(String path, String param, String attack) {
            super(path, param, attack);
        }

        @Override
        protected String getDirs() {
            return DIRS_LISTING;
        }
    }

    private static class ListLinuxDirsOnAttack extends ListDirsOnAttack {

        private static final String DIRS_LISTING =
                "<td><a href=\"/bin/\">bin</a></td>"
                        + "<td><a href=\"/etc/\">etc</a></td>"
                        + "<td><a href=\"/boot/\">boot</a></td>"
                        + "<td><a href=\"/proc/\">proc</a></td>"
                        + "<td><a href=\"/tmp/\">tmp</a></td>"
                        + "<td><a href=\"/home/\">home</a></td>";

        public ListLinuxDirsOnAttack(String path, String param, String attack) {
            super(path, param, attack);
        }

        @Override
        protected String getDirs() {
            return DIRS_LISTING;
        }
    }

    private static class ListLinuxDirsOnAttackPlainText extends ListDirsOnAttack {

        private static final String DIRS_LISTING = "etc root tmp bin boot dev home mnt opt proc";

        public ListLinuxDirsOnAttackPlainText(String path, String param, String attack) {
            super(path, param, attack);
        }

        @Override
        protected String getDirs() {
            return DIRS_LISTING;
        }
    }

    private static class ListFalsePositiveDirsOnAttack extends ListDirsOnAttack {

        private static final String DIRS_LISTING =
                "<script src=\"/static/appbuilder/js/bootstrap.min.js\"></script>"
                        + "<div class=\"modal fade\" id=\"modal-confirm\" tabindex=\"-1\" role=\"dialog\">"
                        // etc
                        + "<div id=\"app\" data-bootstrap=\"{&#34;common&#34;: home proc tmp{&#34;conf&#34;:"
                        + "{&#34;SUPERSET_WEBSERVER_TIMEOUT&#34;, etc. are evaluated on the server using the server&#39;\";</div>";

        public ListFalsePositiveDirsOnAttack(String path, String param, String attack) {
            super(path, param, attack);
        }

        @Override
        protected String getDirs() {
            return DIRS_LISTING;
        }
    }

    private static class ListBogusLinuxDirsOnAttack extends ListDirsOnAttack {

        private static final String DIRS_LISTING =
                "<td><a href=\"/bin/\">bin</a></td>"
                        + "<td><a href=\"/getChoice/\">getChoice</a></td>" // Matches etc but isn't
                        // etc
                        + "<td><a href=\"/boot/\">boot</a></td>";

        public ListBogusLinuxDirsOnAttack(String path, String param, String attack) {
            super(path, param, attack);
        }

        @Override
        protected String getDirs() {
            return DIRS_LISTING;
        }
    }

    private static class LocalFileHandler extends NanoServerHandler {

        private final String param;
        private final String[] existingFiles;

        public LocalFileHandler(String path, String param, String... existingFiles) {
            super(path);

            this.param = param;
            this.existingFiles = existingFiles;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (ArrayUtils.contains(existingFiles, value)) {
                return newFixedLengthResponse(
                        Response.Status.OK, NanoHTTPD.MIME_HTML, "File Found");
            }
            return newFixedLengthResponse(
                    Response.Status.NOT_FOUND, NanoHTTPD.MIME_HTML, "404 Not Found");
        }
    }

    private static class Check5Handler extends NanoServerHandler {
        private static final String GENERIC_CONTENT = "<HTML>Some Generic Content</HTML>";

        private final String param;
        private final String fileName;
        private final String content;
        private final boolean passInitialCheck;

        public Check5Handler(String path, String param, String content, boolean passInitialCheck) {
            super(path);
            this.fileName = path.substring(path.lastIndexOf('/') + 1);
            this.param = param;
            this.content = content;
            this.passInitialCheck = passInitialCheck;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String value = getFirstParamValue(session, param);
            if (passInitialCheck && !value.endsWith(fileName)) {
                return newFixedLengthResponse("Error");
            }
            return newFixedLengthResponse(content);
        }
    }

    /**
     * A REST API of the form {@code /api/county/{id}/business-line/{id}} which returns business
     * JSON for any numeric IDs and a 400 for anything else.
     */
    private static class RestNumericIdHandler extends NanoServerHandler {

        RestNumericIdHandler(String path) {
            super(path);
        }

        @Override
        protected Response serve(IHTTPSession session) {
            String[] segments = session.getUri().split("/");
            if (segments.length == 6
                    && "api".equals(segments[1])
                    && "county".equals(segments[2])
                    && segments[3].matches("\\d+")
                    && "business-line".equals(segments[4])
                    && segments[5].matches("\\d+")) {
                return newFixedLengthResponse(
                        Status.OK,
                        "application/json",
                        "{\"county\":%s,\"businessLine\":%s,\"name\":\"Retail\"}"
                                .formatted(segments[3], segments[5]));
            }
            return newFixedLengthResponse(
                    Status.BAD_REQUEST, "application/json", "{\"message\":\"Invalid ID\"}");
        }
    }

    /** Serves a file named by a parameter, returning a 404 for any unknown file. */
    private static class FileDownloadHandler extends NanoServerHandler {

        private final String param;
        private final String existingFile;

        FileDownloadHandler(String path, String param, String existingFile) {
            super(path);
            this.param = param;
            this.existingFile = existingFile;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            if (existingFile.equals(getFirstParamValue(session, param))) {
                return newFixedLengthResponse(Status.OK, "application/pdf", "%PDF-1.4 report");
            }
            return newFixedLengthResponse(Status.NOT_FOUND, NanoHTTPD.MIME_HTML, "Not Found");
        }
    }
}
