/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2025 The ZAP Development Team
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
package org.zaproxy.addon.graphql;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.RETURNS_MOCKS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import java.io.StringWriter;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.WriterAppender;
import org.apache.logging.log4j.core.layout.PatternLayout;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.TableAlert;
import org.parosproxy.paros.db.TableHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.stats.InMemoryStats;
import org.zaproxy.zap.testutils.TestUtils;
import org.zaproxy.zap.utils.ErrorUtils;
import org.zaproxy.zap.utils.OutOfDiskSpaceHandler;
import org.zaproxy.zap.utils.Stats;

class HistoryPersisterUnitTest extends TestUtils {

    private InMemoryStats stats;
    private TableHistory tableHistory;
    private Logger logger;
    private Level originalLevel;
    private StringWriter logWriter;
    private WriterAppender appender;

    @BeforeEach
    void setUp() throws Exception {
        setUpZap();

        tableHistory =
                mock(
                        TableHistory.class,
                        withSettings()
                                .defaultAnswer(RETURNS_MOCKS)
                                .strictness(Strictness.LENIENT));
        HistoryReference.setTableHistory(tableHistory);
        HistoryReference.setTableAlert(
                mock(
                        TableAlert.class,
                        withSettings()
                                .defaultAnswer(RETURNS_MOCKS)
                                .strictness(Strictness.LENIENT)));

        stats = new InMemoryStats();
        Stats.addListener(stats);

        logger = (Logger) LogManager.getLogger(ExtensionGraphQl.class);
        originalLevel = logger.getLevel();
        logWriter = new StringWriter();
        appender =
                WriterAppender.newBuilder()
                        .setName("HistoryPersisterTestAppender")
                        .setLayout(
                                PatternLayout.newBuilder()
                                        .withPattern(PatternLayout.TTCC_CONVERSION_PATTERN)
                                        .build())
                        .setTarget(logWriter)
                        .build();
        appender.start();
        logger.addAppender(appender);
        logger.setLevel(Level.ALL);
    }

    @AfterEach
    void cleanUp() {
        HistoryReference.setTableHistory(null);
        HistoryReference.setTableAlert(null);
        ErrorUtils.setOutOfDiskSpaceHandler(null);
        if (appender != null) {
            logger.removeAppender(appender);
            appender.stop();
        }
        logger.setLevel(originalLevel);
    }

    @Test
    void shouldIncrementMessagesAddedStatOnSuccess() throws Exception {
        // Given
        HistoryPersister historyPersister = new HistoryPersister();
        HttpMessage message = mock(HttpMessage.class, withSettings().defaultAnswer(RETURNS_MOCKS));
        // When
        historyPersister.handleMessage(message, 1);
        // Then
        assertThat(stats.getStat(GraphQlStats.MESSAGES_ADDED), is(1L));
    }

    @Test
    void shouldStopParserThreadAndNotLogWhenOutOfDiskSpace() throws Exception {
        // Given
        DatabaseException dbException =
                new DatabaseException("Failed", new Exception("Data File size limit is reached"));
        when(tableHistory.write(anyLong(), anyInt(), any())).thenThrow(dbException);
        OutOfDiskSpaceHandler handler = mock(OutOfDiskSpaceHandler.class);
        when(handler.handleDiskSpaceException(dbException)).thenReturn(true);
        ErrorUtils.setOutOfDiskSpaceHandler(handler);

        HistoryPersister historyPersister = new HistoryPersister();
        HttpMessage message = mock(HttpMessage.class, withSettings().defaultAnswer(RETURNS_MOCKS));
        // When
        ParserThread parserThread = runInParserThread(historyPersister, message);
        // Then
        verify(handler).handleDiskSpaceException(dbException);
        assertThat(parserThread.isRunning(), is(false));
        assertThat(logWriter.toString(), is(""));
    }

    @Test
    void shouldLogAndNotStopParserThreadOnNonDiskSpaceException() throws Exception {
        // Given
        DatabaseException dbException = new DatabaseException("Some other error");
        when(tableHistory.write(anyLong(), anyInt(), any())).thenThrow(dbException);
        OutOfDiskSpaceHandler handler = mock(OutOfDiskSpaceHandler.class);
        when(handler.handleDiskSpaceException(dbException)).thenReturn(false);
        ErrorUtils.setOutOfDiskSpaceHandler(handler);

        HistoryPersister historyPersister = new HistoryPersister();
        HttpMessage message = mock(HttpMessage.class, withSettings().defaultAnswer(RETURNS_MOCKS));
        // When
        ParserThread parserThread = runInParserThread(historyPersister, message);
        // Then
        verify(handler).handleDiskSpaceException(dbException);
        assertThat(parserThread.isRunning(), is(true));
        assertThat(logWriter.toString(), containsString("Some other error"));
    }

    private static ParserThread runInParserThread(
            HistoryPersister historyPersister, HttpMessage message) throws InterruptedException {
        ParserThread parserThread =
                new ParserThread("Test-ParserThread") {
                    @Override
                    public void run() {
                        historyPersister.handleMessage(message, 1);
                    }
                };
        parserThread.startParser();
        parserThread.join(5000);
        return parserThread;
    }
}
