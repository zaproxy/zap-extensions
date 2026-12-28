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
package org.zaproxy.zap.extension.pscanrules;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.zap.extension.pscanrules.KnownVulnerabilities.VersionRange;
import org.zaproxy.zap.extension.pscanrules.KnownVulnerabilities.Vulnerability;
import org.zaproxy.zap.extension.pscanrules.NginxAdvisories.Advisory;

class NginxAdvisoriesUnitTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 28);

    private static final String XML =
            """
            <?xml version="1.0"?>
            <!DOCTYPE article SYSTEM "../../dtd/article.dtd">
            <article name="nginx security advisories" lang="en">
            <section>
            <security>

            <item name="Use-after-free in HTTP/2"
                  advisory="https://my.f5.com/manage/s/article/K1"
                  cve="2026-123633"
                  good="1.31.9+, 1.30.7+"
                  vulnerable="1.19.7-1.31.8">
            <patch name="patch.2026.txt" versions="1.19.7-1.31.8" />
            <patch />
            </item>

            <item name="Memory corruption in HTTP &amp; mail"
                  cert="120541"
                  cve="2026-121810"
                  good="1.31.9+"
                  vulnerable="1.31.4-1.31.8" />

            <item name="Vulnerabilities with Windows 8.3 filename pseudonyms"
                  core="CORE-2010-0121"
                  href="http://www.coresecurity.com/content/filename-pseudonyms-vulnerabilities"
                  good="0.8.33+, 0.7.65+"
                  vulnerable="nginx/Windows 0.7.52-0.8.32" />

            <item name="An error log data are not sanitized"
                  cve="2009-4487"
                  good="none"
                  vulnerable="all" />

            </security>
            </section>
            </article>
            """;

    @Test
    void shouldParseAdvisories() {
        // Given / When
        List<Advisory> advisories = NginxAdvisories.parse(XML);
        // Then
        assertThat(advisories.size(), is(4));
        assertThat(
                advisories.get(0),
                is(
                        new Advisory(
                                "CVE-2026-123633",
                                "Use-after-free in HTTP/2",
                                "https://my.f5.com/manage/s/article/K1",
                                "1.19.7-1.31.8",
                                "1.31.9+, 1.30.7+")));
    }

    @Test
    void shouldParseAdvisoryWithoutAdvisoryUrlOrPatches() {
        // Given / When
        Advisory advisory = NginxAdvisories.parse(XML).get(1);
        // Then
        assertThat(advisory.id(), is("CVE-2026-121810"));
        assertThat(advisory.title(), is("Memory corruption in HTTP & mail"));
        assertThat(advisory.advisoryUrl(), is(nullValue()));
    }

    @Test
    void shouldParseAdvisoryWithoutCveUsingItsCoreIdAndHref() {
        // Given / When
        Advisory advisory = NginxAdvisories.parse(XML).get(2);
        // Then
        assertThat(advisory.id(), is("CORE-2010-0121"));
        assertThat(advisory.hasCve(), is(false));
        assertThat(
                advisory.advisoryUrl(),
                is("http://www.coresecurity.com/content/filename-pseudonyms-vulnerabilities"));
    }

    @Test
    void shouldNotLoadExternalDtd() {
        // Given
        String xml =
                """
                <?xml version="1.0"?>
                <!DOCTYPE article SYSTEM "http://localhost:1/unreachable.dtd">
                <article><security>
                <item name="Title" cve="2020-0001" good="1.0.6+" vulnerable="1.0.0-1.0.5" />
                </security></article>
                """;
        // When
        List<Advisory> advisories = NginxAdvisories.parse(xml);
        // Then
        assertThat(advisories.size(), is(1));
    }

    @Test
    void shouldFailToParseDoctypeWithEntities() {
        // Given
        String xml =
                """
                <?xml version="1.0"?>
                <!DOCTYPE article [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
                <article><security>
                <item name="&xxe;" cve="2020-0001" good="1.0.6+" vulnerable="1.0.0-1.0.5" />
                </security></article>
                """;
        // When / Then
        assertThrows(IllegalArgumentException.class, () -> NginxAdvisories.parse(xml));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "<html>",
                "<article><security/></article>",
                "<article><security><item cve=\"2020-0001\" good=\"1.0.6+\" vulnerable=\"1.0.0-1.0.5\"/></security></article>",
                "<article><security><item name=\"T\" good=\"1.0.6+\" vulnerable=\"1.0.0-1.0.5\"/></security></article>",
                "<article><security><item name=\"T\" cve=\"2020-0001\" vulnerable=\"1.0.0-1.0.5\"/></security></article>",
                "<article><security><item name=\"T\" cve=\"2020-0001\" good=\"1.0.6+\"/></security></article>"
            })
    void shouldFailToParseMalformedOrIncompleteInput(String xml) {
        // Given / When / Then
        assertThrows(IllegalArgumentException.class, () -> NginxAdvisories.parse(xml));
    }

    @Test
    void shouldConvertAdvisoryWithPatchedStableLineRemovedFromRange() {
        // Given
        Advisory advisory = NginxAdvisories.parse(XML).get(0);
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(
                v.affected(),
                contains(
                        new VersionRange("1.19.7", "1.30.7", false),
                        new VersionRange("1.31.0", "1.31.9", false)));
        assertThat(v.cve(), is("CVE-2026-123633"));
        assertThat(v.source(), is("nginx-advisories"));
        assertThat(
                v.links(),
                contains(
                        "https://my.f5.com/manage/s/article/K1",
                        "https://nginx.org/en/security_advisories.html",
                        "https://www.cve.org/CVERecord?id=CVE-2026-123633",
                        "https://nvd.nist.gov/vuln/detail/CVE-2026-123633"));
    }

    @Test
    void shouldNotAffectVersionsOfPatchedStableLine() {
        // Given
        Advisory advisory =
                new Advisory(
                        "CVE-2022-41741",
                        "Memory corruption",
                        null,
                        "1.1.3-1.23.1, 1.0.7-1.0.15",
                        "1.23.2+, 1.22.1+");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(
                v.affected(),
                contains(
                        new VersionRange("1.0.7", "1.0.16", false),
                        new VersionRange("1.1.3", "1.22.1", false),
                        new VersionRange("1.23.0", "1.23.2", false)));
        assertThat(v.affects("1.22.0"), is(true));
        assertThat(v.affects("1.22.1"), is(false));
        assertThat(v.affects("1.22.9"), is(false));
        assertThat(v.affects("1.23.1"), is(true));
        assertThat(v.affects("1.23.2"), is(false));
    }

    @Test
    void shouldConvertSingleVulnerableVersion() {
        // Given
        Advisory advisory =
                new Advisory(
                        "CVE-2024-24989", "NULL pointer dereference", null, "1.25.3", "1.25.4+");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.affected(), contains(new VersionRange("1.25.3", "1.25.4", false)));
    }

    @Test
    void shouldAssumeWindowsOnlyRanges() {
        // Given
        Advisory advisory = NginxAdvisories.parse(XML).get(2);
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(
                v.affected(),
                contains(
                        new VersionRange("0.7.52", "0.7.65", true),
                        new VersionRange("0.8.0", "0.8.33", true)));
        assertThat(
                v.links(),
                contains(
                        "http://www.coresecurity.com/content/filename-pseudonyms-vulnerabilities",
                        "https://nginx.org/en/security_advisories.html"));
        assertThat(v.published(), is(nullValue()));
        assertThat(v.description(), is(""));
    }

    @Test
    void shouldSkipAdvisoryWithoutVersionRanges() {
        // Given
        Advisory advisory = NginxAdvisories.parse(XML).get(3);
        // When
        var vulnerability = NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY);
        // Then
        assertThat(vulnerability.isEmpty(), is(true));
    }

    @ParameterizedTest
    @CsvSource({"LOW, low", "MEDIUM, medium", "HIGH, high", "CRITICAL, critical"})
    void shouldMapCvssSeverity(String cvssSeverity, String expected) throws Exception {
        // Given
        JsonNode record = recordWithMetrics("{ \"cvssV3_1\": " + metric(7.0, cvssSeverity) + " }");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is(expected));
        assertThat(v.cvss(), is(7.0));
    }

    @Test
    void shouldPreferNewestCvssVersion() throws Exception {
        // Given
        JsonNode record =
                recordWithMetrics(
                        "{ \"cvssV3_0\": "
                                + metric(9.8, "CRITICAL")
                                + ", \"cvssV3_1\": "
                                + metric(5.0, "MEDIUM")
                                + ", \"cvssV4_0\": "
                                + metric(2.0, "LOW")
                                + " }");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("low"));
        assertThat(v.cvss(), is(2.0));
    }

    @Test
    void shouldUseNewestVersionAcrossMetricsOfTheRecord() throws Exception {
        // Given
        JsonNode record =
                recordWithMetrics(
                        "{ \"cvssV3_1\": "
                                + metric(5.0, "MEDIUM")
                                + " }, { \"cvssV4_0\": "
                                + metric(8.7, "HIGH")
                                + " }");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("high"));
        assertThat(v.cvss(), is(8.7));
    }

    @Test
    void shouldSkipUnusableMetricInFavourOfOlderVersion() throws Exception {
        // Given
        JsonNode record =
                recordWithMetrics(
                        "{ \"cvssV4_0\": "
                                + metric(0.0, "NONE")
                                + ", \"cvssV3_1\": "
                                + metric(6.1, "MEDIUM")
                                + " }");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("medium"));
        assertThat(v.cvss(), is(6.1));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "{ \"containers\": { \"cna\": {} } }",
                "{ \"containers\": { \"cna\": { \"metrics\": [ { \"other\": { \"baseScore\": 5.0 } } ] } } }",
                "{ \"containers\": { \"cna\": { \"metrics\": [ { \"cvssV3_1\": { \"baseScore\": 5.0 } } ] } } }",
                "{ \"containers\": { \"cna\": { \"metrics\": [ { \"cvssV3_1\": { \"baseSeverity\": \"HIGH\" } } ] } } }"
            })
    void shouldUseFallbackSeverityAndNoScoreAndWarnWithoutUsableCvssMetric(String json)
            throws Exception {
        // Given
        JsonNode record = MAPPER.readTree(json);
        // When
        String output =
                capture(() -> NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY));
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("medium"));
        assertThat(v.cvss(), is(nullValue()));
        assertThat(output, containsString("WARNING: No CVSS metric for CVE-2020-0001"));
    }

    @Test
    void shouldUseCvssMetricOfAdpContainerWhenNoneInCna() throws Exception {
        // Given
        JsonNode record =
                MAPPER.readTree(
                        "{ \"containers\": { \"cna\": {}, \"adp\": [ { \"title\": \"No metrics\" }, { \"metrics\": [ { \"cvssV3_1\": "
                                + metric(7.4, "HIGH")
                                + " } ] } ] } }");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("high"));
        assertThat(v.cvss(), is(7.4));
    }

    @Test
    void shouldPreferCvssMetricOfCnaToThatOfAdpContainer() throws Exception {
        // Given
        JsonNode record =
                MAPPER.readTree(
                        "{ \"containers\": { \"cna\": { \"metrics\": [ { \"cvssV3_1\": "
                                + metric(4.0, "MEDIUM")
                                + " } ] }, \"adp\": [ { \"metrics\": [ { \"cvssV4_0\": "
                                + metric(9.0, "CRITICAL")
                                + " } ] } ] } }");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("medium"));
        assertThat(v.cvss(), is(4.0));
    }

    @Test
    void shouldOnlyParseItemsOfSecuritySection() {
        // Given
        String xml =
                """
                <article>
                <para><list><item>Not an advisory</item></list></para>
                <security>
                <item name="Title" cve="2020-0001" good="1.0.6+" vulnerable="1.0.0-1.0.5" />
                </security>
                </article>
                """;
        // When
        List<Advisory> advisories = NginxAdvisories.parse(xml);
        // Then
        assertThat(advisories.size(), is(1));
        assertThat(advisories.get(0).id(), is("CVE-2020-0001"));
    }

    @Test
    void shouldFailToParseWithoutSecuritySection() {
        // Given
        String xml =
                "<article><item name=\"T\" cve=\"2020-0001\" good=\"1.0.6+\" vulnerable=\"1.0.0-1.0.5\"/></article>";
        // When / Then
        assertThrows(IllegalArgumentException.class, () -> NginxAdvisories.parse(xml));
    }

    @Test
    void shouldKeepExistingRatingAndWarnWithoutUsableCvssMetric() throws Exception {
        // Given
        JsonNode record = MAPPER.readTree("{ \"containers\": { \"cna\": {} } }");
        Map<String, Vulnerability> existing = existing(vulnerability("CVE-2020-0001", "high"));
        // When
        String output =
                capture(() -> NginxAdvisories.toVulnerability(advisory(), record, existing, TODAY));
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, existing, TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("high"));
        assertThat(v.cvss(), is(nullValue()));
        assertThat(v.severityAssumed(), is(nullValue()));
        assertThat(output, containsString("WARNING: No CVSS metric for CVE-2020-0001"));
        assertThat(output, containsString("(kept from the existing data)"));
    }

    @Test
    void shouldKeepExistingRatingWithoutCveRecord() {
        // Given
        Advisory advisory = NginxAdvisories.parse(XML).get(2);
        Map<String, Vulnerability> existing = existing(vulnerability("CORE-2010-0121", "high"));
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory, null, existing, TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("high"));
        assertThat(v.severityAssumed(), is(nullValue()));
    }

    @Test
    void shouldCarryOverAssumedSeverityAndItsDate() {
        // Given
        Map<String, Vulnerability> existing =
                existing(assumed(vulnerability("CVE-2020-0001", "medium"), "2026-01-01"));
        // When
        String output =
                capture(() -> NginxAdvisories.toVulnerability(advisory(), null, existing, TODAY));
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), null, existing, TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("medium"));
        assertThat(v.severityAssumed(), is("2026-01-01"));
        assertThat(output, containsString("(assumed on 2026-01-01, carried over)"));
    }

    @Test
    void shouldReplaceAssumedSeverityWithCvssSeverity() throws Exception {
        // Given
        JsonNode record = recordWithMetrics("{ \"cvssV3_1\": " + metric(3.1, "LOW") + " }");
        Map<String, Vulnerability> existing =
                existing(assumed(vulnerability("CVE-2020-0001", "medium"), "2026-01-01"));
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, existing, TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("low"));
        assertThat(v.severityAssumed(), is(nullValue()));
    }

    @Test
    void shouldPreferCvssSeverityToExistingRating() throws Exception {
        // Given
        JsonNode record = recordWithMetrics("{ \"cvssV3_1\": " + metric(3.1, "LOW") + " }");
        Map<String, Vulnerability> existing = existing(vulnerability("CVE-2020-0001", "high"));
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, existing, TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("low"));
    }

    @Test
    void shouldIndexExistingVulnerabilitiesById() {
        // Given
        Vulnerability first = vulnerability("CVE-2020-0001", "high");
        Vulnerability second = vulnerability("CVE-2020-0002", "low");
        KnownVulnerabilities existing =
                new KnownVulnerabilities(null, null, null, List.of(first, second));
        // When
        Map<String, Vulnerability> byId = NginxAdvisories.byId(existing);
        // Then
        assertThat(byId, is(Map.of("CVE-2020-0001", first, "CVE-2020-0002", second)));
    }

    @Test
    void shouldAssumeMediumSeverityWithDateForNewAdvisoryWithoutUsableCvssMetric() {
        // Given
        Advisory advisory = NginxAdvisories.parse(XML).get(2);
        // When
        String output =
                capture(() -> NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY));
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.severity(), is("medium"));
        assertThat(v.cvss(), is(nullValue()));
        assertThat(v.severityAssumed(), is("2026-12-28"));
        assertThat(output, containsString("WARNING: No CVSS metric for CORE-2010-0121"));
        assertThat(output, containsString("(assumed)"));
    }

    @Test
    void shouldReadAndWriteAssumedSeverityDate(@TempDir Path dir) throws Exception {
        // Given
        Vulnerability v = assumed(vulnerability("CVE-2020-0001", "medium"), "2026-12-28");
        Path file = dir.resolve("known.json");
        Files.writeString(
                file,
                KnownVulnerabilitiesUpdater.toJson(
                        new KnownVulnerabilities(null, 1, "2026-12-28", List.of(v))));
        // When
        Vulnerability loaded = KnownVulnerabilities.load(file).vulnerabilities().get(0);
        // Then
        assertThat(Files.readString(file), containsString("\"severityAssumed\": \"2026-12-28\""));
        assertThat(loaded.severityAssumed(), is("2026-12-28"));
    }

    @Test
    void shouldNotWriteAssumedSeverityDateForRatedSeverity(@TempDir Path dir) throws Exception {
        // Given
        Vulnerability v = vulnerability("CVE-2020-0001", "high");
        // When
        String json =
                KnownVulnerabilitiesUpdater.toJson(
                        new KnownVulnerabilities(null, 1, "2026-12-28", List.of(v)));
        // Then
        assertThat(json.contains("severityAssumed"), is(false));
    }

    @ParameterizedTest
    @CsvSource({"all", "1.0-1.2", "1.0.0-1.0.5-1.0.6", "1.0.0 - 1.0.5"})
    void shouldFailOnUnexpectedVulnerableVersions(String vulnerable) {
        // Given
        Advisory advisory = new Advisory("CVE-2020-0001", "Title", null, vulnerable, "1.0.6+");
        // When / Then
        assertThrows(
                IllegalArgumentException.class,
                () -> NginxAdvisories.toVulnerability(advisory, null, Map.of(), TODAY));
    }

    @Test
    void shouldAddDescriptionAndPublishedDateFromCveRecord() throws Exception {
        // Given
        Advisory advisory =
                new Advisory(
                        "CVE-2024-7347",
                        "Buffer over-read",
                        null,
                        "1.5.13-1.27.0",
                        "1.27.1+, 1.26.2+");
        JsonNode record =
                MAPPER.readTree(
                        """
                        { "cveMetadata": { "cveId": "CVE-2024-7347", "datePublished": "2024-08-14T14:32:33.913Z" },
                          "containers": { "cna": {
                            "datePublic": "2024-08-14T14:00:00.000Z",
                            "descriptions": [ { "lang": "en", "value": "NGINX Open Source and NGINX Plus have a vulnerability in the ngx_http_mp4_module, which might allow an attacker to over-read worker process memory." } ],
                            "metrics": [ { "format": "CVSS", "cvssV3_1": { "baseScore": 5.7, "baseSeverity": "MEDIUM" }, "cvssV4_0": { "baseScore": 5.9, "baseSeverity": "MEDIUM" } } ] } } }
                        """);
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory, record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(
                v.description(),
                is(
                        "NGINX Open Source and NGINX Plus have a vulnerability in the ngx_http_mp4_module, which might allow an attacker to over-read worker process memory."));
        assertThat(v.cvss(), is(5.9));
        assertThat(v.published(), is("2024-08-14"));
    }

    @Test
    void shouldUsePublicDateWhenNoPublishedDate() throws Exception {
        // Given
        JsonNode record =
                MAPPER.readTree(
                        """
                        { "containers": { "cna": {
                            "datePublic": "2010-06-01T00:00:00.000Z",
                            "descriptions": [ { "lang": "en", "value": "Something happens." } ] } } }
                        """);
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.published(), is("2010-06-01"));
        assertThat(v.description(), is("Something happens."));
    }

    @Test
    void shouldLeaveDetailsEmptyForRecordWithoutThem() throws Exception {
        // Given
        JsonNode record = MAPPER.readTree("{ \"containers\": { \"cna\": {} } }");
        // When
        Vulnerability v =
                NginxAdvisories.toVulnerability(advisory(), record, Map.of(), TODAY).orElseThrow();
        // Then
        assertThat(v.description(), is(""));
        assertThat(v.cvss(), is(nullValue()));
        assertThat(v.published(), is(nullValue()));
        assertThat(v.affected().isEmpty(), is(false));
    }

    private static Vulnerability vulnerability(String cve, String severity) {
        return new Vulnerability(
                cve, null, "Title", "", severity, null, null, List.of(), List.of(), null, null);
    }

    private static Map<String, Vulnerability> existing(Vulnerability... vulnerabilities) {
        return NginxAdvisories.byId(
                new KnownVulnerabilities(null, null, null, List.of(vulnerabilities)));
    }

    private static Vulnerability assumed(Vulnerability v, String date) {
        return new Vulnerability(
                v.cve(),
                v.ghsa(),
                v.name(),
                v.description(),
                v.severity(),
                v.cvss(),
                v.component(),
                v.affected(),
                v.links(),
                v.published(),
                v.source(),
                date);
    }

    private static Advisory advisory() {
        return new Advisory("CVE-2020-0001", "Title", null, "1.0.0-1.0.5", "1.0.6+");
    }

    private static String metric(double score, String severity) {
        return "{ \"baseScore\": " + score + ", \"baseSeverity\": \"" + severity + "\" }";
    }

    private static JsonNode recordWithMetrics(String metrics) throws Exception {
        return MAPPER.readTree(
                "{ \"containers\": { \"cna\": { \"metrics\": [ " + metrics + " ] } } }");
    }

    private static String capture(Runnable action) {
        PrintStream original = System.out;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        System.setOut(new PrintStream(out));
        try {
            action.run();
        } finally {
            System.setOut(original);
        }
        return out.toString();
    }
}
