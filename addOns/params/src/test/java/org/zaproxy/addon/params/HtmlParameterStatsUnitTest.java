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
package org.zaproxy.addon.params;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;

import java.util.HashSet;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HtmlParameter;
import org.zaproxy.addon.params.internal.db.ParamsDao;

/** Unit tests for {@link HtmlParameterStats}. */
class HtmlParameterStatsUnitTest {

    private HtmlParameterStats newStats() {
        return new HtmlParameterStats("s", "n", HtmlParameter.Type.url, "v0", new HashSet<>());
    }

    @Test
    void shouldStopRetainingValuesAtCap() {
        // Given
        HtmlParameterStats stats = newStats();
        // When
        for (int i = 1; i < ParamsDao.MAX_VALUES + 10; i++) {
            stats.addValue("v" + i);
        }
        // Then
        assertThat(stats.getValues().size(), is(ParamsDao.MAX_VALUES));
        assertThat(stats.isValuesCapped(), is(true));
        assertThat(stats.addValue("other"), is(false));
    }

    @Test
    void shouldQueueOnlyNewValuesForPersistence() {
        // Given
        HtmlParameterStats stats = newStats();
        // When
        stats.addValue("v0");
        stats.addValue("v1");
        // Then
        assertThat(stats.drainPendingValues(), contains("v0", "v1"));
        assertThat(stats.drainPendingValues(), is(empty()));
    }

    @Test
    void shouldNotNeedUpdateAfterFewUses() {
        // Given
        HtmlParameterStats stats = newStats();
        stats.markPersisted();
        // When
        stats.incTimesUsed();
        // Then
        assertThat(stats.needsUpdate(), is(false));
    }

    @Test
    void shouldNeedUpdateAfterManyUses() {
        // Given
        HtmlParameterStats stats = newStats();
        stats.markPersisted();
        // When
        for (int i = 0; i < 100; i++) {
            stats.incTimesUsed();
        }
        // Then
        assertThat(stats.needsUpdate(), is(true));
    }

    @Test
    void shouldNeedUpdateAfterFlagChange() {
        // Given
        HtmlParameterStats stats = newStats();
        stats.markPersisted();
        // When
        stats.addFlag("session");
        // Then
        assertThat(stats.needsUpdate(), is(true));
    }
}
