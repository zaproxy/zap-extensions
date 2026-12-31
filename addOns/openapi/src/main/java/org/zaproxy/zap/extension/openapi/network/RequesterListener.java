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
package org.zaproxy.zap.extension.openapi.network;

import org.parosproxy.paros.network.HttpMessage;

public interface RequesterListener {

    void handleMessage(HttpMessage message, int initiator);

    /**
     * Called once a request has been sent and its response, after any redirections, received. Not
     * called if sending the request failed, for example, because of a timeout.
     *
     * @param message the message of the request that completed.
     * @param initiator the initiator of the request.
     */
    default void requestCompleted(HttpMessage message, int initiator) {}
}
