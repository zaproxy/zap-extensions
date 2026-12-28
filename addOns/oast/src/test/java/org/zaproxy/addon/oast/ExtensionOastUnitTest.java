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
package org.zaproxy.addon.oast;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.zaproxy.addon.oast.internal.OastPermanentDatabase;

/** Unit test for {@link ExtensionOast}. */
class ExtensionOastUnitTest {

    @Test
    void shouldNotRetryLoadingPermanentDatabaseAfterFailure() {
        // Given
        AtomicInteger initAttempts = new AtomicInteger();
        ExtensionOast extension =
                new ExtensionOast() {
                    @Override
                    OastPermanentDatabase createPermanentDatabase() {
                        initAttempts.incrementAndGet();
                        throw new RuntimeException("corrupt permanent database");
                    }
                };
        // When / Then
        assertDoesNotThrow(() -> extension.trimDatabase(7));
        assertDoesNotThrow(() -> extension.trimDatabase(7));
        assertDoesNotThrow(() -> extension.trimDatabase(30));
        assertThat(initAttempts.get(), is(1));
    }

    @Test
    void shouldDelegateToPermanentDatabaseWhenLoaded() {
        // Given
        OastPermanentDatabase mockDb = mock(OastPermanentDatabase.class);
        AtomicInteger initAttempts = new AtomicInteger();
        ExtensionOast extension =
                new ExtensionOast() {
                    @Override
                    OastPermanentDatabase createPermanentDatabase() {
                        initAttempts.incrementAndGet();
                        return mockDb;
                    }
                };
        // When
        extension.trimDatabase(14);
        extension.trimDatabase(30);
        // Then
        assertThat(initAttempts.get(), is(1));
        verify(mockDb).trim(14);
        verify(mockDb).trim(30);
    }
}
