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
package org.zaproxy.zap.extension.zest;

import java.util.function.Supplier;
import javax.swing.JButton;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.help.ExtensionHelp;
import org.zaproxy.zap.view.LayoutHelper;
import org.zaproxy.zap.view.StandardFieldsDialog;
import org.zaproxy.zest.core.v1.ZestElement;

/** Helpers for linking the Zest UI to the Zest help pages. */
public final class ZestHelp {

    /** The prefix of all of the Zest help IDs. */
    public static final String HELP_ID_PREFIX = "addon.zest.";

    /** The help ID of the page listing all of the Zest statements. */
    public static final String HELP_ID_STATEMENTS = HELP_ID_PREFIX + "statements";

    public static final String HELP_ID_EDITING = HELP_ID_PREFIX + "editing";
    public static final String HELP_ID_OPTIONS = HELP_ID_PREFIX + "options";
    public static final String HELP_ID_RECORDING = HELP_ID_PREFIX + "recording";
    public static final String HELP_ID_RUNNING = HELP_ID_PREFIX + "running";
    public static final String HELP_ID_SCRIPT_TYPES = HELP_ID_PREFIX + "scripttypes";
    public static final String HELP_ID_VARIABLES = HELP_ID_PREFIX + "variables";

    private ZestHelp() {}

    /**
     * Gets the help ID for the given type of Zest element, which is the {@link #HELP_ID_PREFIX}
     * followed by the simple name of the class, for example {@code addon.zest.ZestActionSleep}.
     *
     * @param elementClass the class of the Zest element.
     * @return the help ID, or {@link #HELP_ID_STATEMENTS} if the class is {@code null}.
     */
    public static String getHelpId(Class<? extends ZestElement> elementClass) {
        return elementClass == null
                ? HELP_ID_STATEMENTS
                : HELP_ID_PREFIX + elementClass.getSimpleName();
    }

    /**
     * Gets the help ID for the given Zest element.
     *
     * @param element the Zest element.
     * @return the help ID, or {@link #HELP_ID_STATEMENTS} if the element is {@code null}.
     * @see #getHelpId(Class)
     */
    public static String getHelpId(ZestElement element) {
        return getHelpId(element == null ? null : element.getClass());
    }

    /**
     * Adds a help button to the given dialog, in the same position as the standard help button,
     * which shows the help page whose ID is supplied when the button is pressed.
     *
     * <p>Used by dialogs that edit several types of Zest element, for which a fixed help ID (as
     * returned by {@link StandardFieldsDialog#getHelpIndex()}) is not suitable. The dialog must not
     * return a help index.
     *
     * @param dialog the dialog to add the help button to.
     * @param helpIdSupplier supplies the help ID to show.
     */
    public static void addHelpButton(StandardFieldsDialog dialog, Supplier<String> helpIdSupplier) {
        JButton button = new JButton(ExtensionHelp.getHelpIcon());
        button.setToolTipText(Constant.messages.getString("help.dialog.button.tooltip"));
        button.addActionListener(e -> ExtensionHelp.showHelp(helpIdSupplier.get()));
        dialog.getContentPane().add(button, LayoutHelper.getGBC(0, 1, 1, 0.0D));
    }
}
