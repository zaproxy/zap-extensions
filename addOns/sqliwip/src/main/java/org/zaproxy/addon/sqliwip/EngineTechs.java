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

import org.zaproxy.zap.model.Tech;

/**
 * Database engines with error signatures here but no constant in {@link Tech}. Each is a child of
 * {@link Tech#Db}, so it is in scope whenever the whole database group is, and out of scope when
 * only other engines are selected.
 */
final class EngineTechs {

    static final Tech DERBY = new Tech(Tech.Db, "Apache Derby");
    static final Tech INFORMIX = new Tech(Tech.Db, "Informix");
    static final Tech INGRES = new Tech(Tech.Db, "Ingres");
    static final Tech INSTANTDB = new Tech(Tech.Db, "InstantDB");
    static final Tech INTERBASE = new Tech(Tech.Db, "Interbase");
    static final Tech IDS_SERVER = new Tech(Tech.Db, "IDS Server");
    static final Tech POINTBASE = new Tech(Tech.Db, "Pointbase");

    private EngineTechs() {}
}
