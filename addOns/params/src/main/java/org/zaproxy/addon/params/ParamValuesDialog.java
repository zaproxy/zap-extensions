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

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import javax.swing.AbstractAction;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.params.internal.db.ParamsDao;

/** A read-only dialog listing all the values retained for a parameter. */
@SuppressWarnings("serial")
class ParamValuesDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    ParamValuesDialog(HtmlParameterStats param) {
        super(
                View.getSingleton().getMainFrame(),
                Constant.messages.getString("params.values.dialog.title", param.getName()),
                true);

        var values = param.getValuesList();
        String header =
                param.isValuesCapped()
                        ? Constant.messages.getString(
                                "params.values.dialog.header.capped",
                                values.size(),
                                ParamsDao.MAX_VALUES)
                        : Constant.messages.getString(
                                "params.values.dialog.header", values.size(), values.size());

        DefaultTableModel model =
                new DefaultTableModel(
                        new Object[] {Constant.messages.getString("params.table.header.values")},
                        0) {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public boolean isCellEditable(int row, int column) {
                        return false;
                    }
                };
        values.forEach(v -> model.addRow(new Object[] {v}));
        JTable table = new JTable(model);
        table.setAutoCreateRowSorter(true);

        JButton close = new JButton(Constant.messages.getString("params.values.dialog.close"));
        close.addActionListener(e -> dispose());

        JPanel buttons = new JPanel();
        buttons.add(close);

        JPanel content = new JPanel(new BorderLayout(0, 5));
        content.setBorder(new EmptyBorder(8, 8, 8, 8));
        content.add(new JLabel(header), BorderLayout.NORTH);
        content.add(new JScrollPane(table), BorderLayout.CENTER);
        content.add(buttons, BorderLayout.SOUTH);

        setContentPane(content);
        setPreferredSize(new Dimension(500, 400));
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        getRootPane().setDefaultButton(close);
        getRootPane()
                .getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "close");
        getRootPane()
                .getActionMap()
                .put(
                        "close",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                dispose();
                            }
                        });
        pack();
        setLocationRelativeTo(View.getSingleton().getMainFrame());
    }
}
