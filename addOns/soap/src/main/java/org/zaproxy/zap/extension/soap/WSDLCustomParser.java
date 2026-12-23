/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2014 The ZAP Development Team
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
package org.zaproxy.zap.extension.soap;

import com.predic8.schema.Attribute;
import com.predic8.schema.Choice;
import com.predic8.schema.ComplexContent;
import com.predic8.schema.ComplexType;
import com.predic8.schema.Element;
import com.predic8.schema.Extension;
import com.predic8.schema.Include;
import com.predic8.schema.Sequence;
import com.predic8.schema.SimpleType;
import com.predic8.schema.restriction.BaseRestriction;
import com.predic8.schema.restriction.facet.EnumerationFacet;
import com.predic8.soamodel.ModelAccessException;
import com.predic8.soamodel.WrongGrammarException;
import com.predic8.wsdl.AbstractBinding;
import com.predic8.wsdl.Binding;
import com.predic8.wsdl.BindingOperation;
import com.predic8.wsdl.Definitions;
import com.predic8.wsdl.Import;
import com.predic8.wsdl.Operation;
import com.predic8.wsdl.Part;
import com.predic8.wsdl.Port;
import com.predic8.wsdl.PortType;
import com.predic8.wsdl.Service;
import com.predic8.wsdl.WSDLParser;
import com.predic8.wsdl.WSDLParserContext;
import com.predic8.wstool.creator.RequestCreator;
import com.predic8.wstool.creator.SOARequestCreator;
import com.predic8.xml.util.ExternalResolver;
import com.predic8.xml.util.ResourceDownloadException;
import com.predic8.xml.util.ResourceResolver;
import groovy.xml.MarkupBuilder;
import java.awt.EventQueue;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.codehaus.groovy.runtime.metaclass.MissingPropertyExceptionNoStack;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpSender;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.commonlib.ValueProvider;
import org.zaproxy.zap.network.HttpRedirectionValidator;
import org.zaproxy.zap.network.HttpRequestBody;
import org.zaproxy.zap.network.HttpRequestConfig;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.Stats;
import org.zaproxy.zap.utils.ThreadUtils;

public class WSDLCustomParser {

    private static final Logger LOGGER = LogManager.getLogger(WSDLCustomParser.class);
    private static final String WSDL_NAMESPACE = "http://schemas.xmlsoap.org/wsdl/";
    private static int keyIndex = -1;
    private SOAPMsgConfig lastConfig; // Only used for unit testing purposes.
    private final Supplier<ValueProvider> valueProviderSupplier;
    private final TableWsdl table;
    private final Supplier<Date> dateSupplier;

    public WSDLCustomParser(Supplier<ValueProvider> valueProviderSupplier, TableWsdl table) {
        this(valueProviderSupplier, table, Date::new);
    }

    WSDLCustomParser(
            Supplier<ValueProvider> valueProviderSupplier,
            TableWsdl table,
            Supplier<Date> dateSupplier) {
        this.valueProviderSupplier = valueProviderSupplier;
        this.table = table;
        this.dateSupplier = dateSupplier;
    }

    /* Import a WSDL document from a URL synchronously. */
    public void syncImportWsdlUrl(final String url, int maxMessages) {
        syncImportWsdlUrl(url, maxMessages, null);
    }

    /* Import a WSDL document from a URL synchronously, with the given user. */
    public void syncImportWsdlUrl(final String url, int maxMessages, User user) {
        parseWSDLUrl(url, maxMessages, user);
    }

    /* Import a WSDL document from a local file synchronously. */
    public void syncImportWsdlFile(final File file, int maxMessages) {
        syncImportWsdlFile(file, maxMessages, null);
    }

    /* Import a WSDL document from a local file synchronously, with the given user. */
    public void syncImportWsdlFile(final File file, int maxMessages, User user) {
        parseWSDLFile(file, maxMessages, user);
    }

    /* Method called from external classes to import a WSDL file from an URL. */
    public void extUrlWSDLImport(final String url, final String threadName, int maxMessages) {
        if (url == null || url.trim().length() <= 0) return;
        // LOGGER.debug("Importing WSDL file from URL: {}", url);
        Thread t =
                new Thread() {
                    @Override
                    public void run() {
                        // Thread name: THREAD_PREFIX + threadId++
                        this.setName(threadName);
                        parseWSDLUrl(url, maxMessages, null);
                    }
                };
        t.start();
    }

    /*
     * Method called from external classes to import a WSDL file specifying content.
     */
    public boolean extContentWSDLImport(final String content) {
        return parseWSDLContent(content);
    }

    public boolean extContentWSDLImport(final String content, final boolean sendMessages) {
        return parseWSDLContent(content, sendMessages, 0, null);
    }

    /*
     * Method called from external classes to import a WSDL file specifying content and the URI it
     * was obtained from, which is used to resolve relative references.
     */
    public boolean extContentWSDLImport(
            final String content, final URI contentUri, final boolean sendMessages) {
        try {
            return parseWSDLContent(content, getBaseDir(contentUri), sendMessages, 0, null);
        } catch (URIException e) {
            LOGGER.warn("Unable to determine the base location of the WSDL: {}", e.getMessage());
            return false;
        }
    }

    /*
     * Method called from external classes to import a WSDL file from a local file.
     */
    public void extFileWSDLImport(final File file, final String threadName, int maxMessages) {
        Thread t =
                new Thread() {
                    @Override
                    public void run() {
                        this.setName(threadName);
                        parseWSDLFile(file, maxMessages, null);
                    }
                };
        t.start();
    }

    /*
     * Tells whether the content looks like a WSDL (1.1), based on its root element only, without
     * parsing it fully or resolving any of its references.
     */
    public boolean canBeWSDLparsed(String content) {
        if (content == null || content.isBlank()) {
            return false;
        }
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        try {
            XMLStreamReader reader = factory.createXMLStreamReader(new StringReader(content));
            try {
                while (reader.hasNext()) {
                    if (reader.next() == XMLStreamConstants.START_ELEMENT) {
                        return WSDL_NAMESPACE.equals(reader.getNamespaceURI())
                                && "definitions".equals(reader.getLocalName());
                    }
                }
            } finally {
                reader.close();
            }
        } catch (XMLStreamException e) {
            LOGGER.debug("The content is not a valid XML document: {}", e.getMessage());
        }
        return false;
    }

    private static HttpRequestConfig createRequestConfig(
            AtomicBoolean requestValid, AtomicReference<URI> effectiveUri) {
        return HttpRequestConfig.builder()
                .setRedirectionValidator(
                        new HttpRedirectionValidator() {
                            @Override
                            public void notifyMessageReceived(HttpMessage msg) {
                                effectiveUri.set(msg.getRequestHeader().getURI());
                            }

                            @Override
                            public boolean isValid(URI redirection) {
                                requestValid.set(isValidForCurrentMode(redirection));
                                return requestValid.get();
                            }
                        })
                .build();
    }

    private static boolean send(HttpSender sender, HttpMessage message) throws IOException {
        return send(sender, message, new AtomicReference<>());
    }

    private static boolean send(
            HttpSender sender, HttpMessage message, AtomicReference<URI> effectiveUri)
            throws IOException {
        if (!isValidForCurrentMode(message.getRequestHeader().getURI())) {
            return false;
        }

        AtomicBoolean requestValid = new AtomicBoolean(true);
        effectiveUri.set(message.getRequestHeader().getURI());
        sender.sendAndReceive(message, createRequestConfig(requestValid, effectiveUri));
        return requestValid.get();
    }

    private static boolean isValidForCurrentMode(URI uri) {
        boolean valid =
                switch (Control.getSingleton().getMode()) {
                    case safe -> false;
                    case protect -> Model.getSingleton().getSession().isInScope(uri.toString());
                    default -> true;
                };
        if (!valid) {
            LOGGER.warn("Request to {} is not allowed in the current ZAP Mode.", uri);
        }
        return valid;
    }

    private static String getBaseDir(URI uri) throws URIException {
        return new URI(uri, createUri(".")).toString();
    }

    /* Locations should be encoded, but unencoded ones (e.g. with spaces) are tolerated. */
    private static URI createUri(String location) throws URIException {
        try {
            return new URI(location, true);
        } catch (URIException e) {
            return new URI(location, false);
        }
    }

    /*
     * Generates WSDL definitions from a WSDL file and then it calls parsing
     * functions.
     */
    private void parseWSDLFile(File file, int maxMessages, User user) {
        if (file == null) return;
        try {
            if (View.isInitialised()) {
                // Switch to the output panel, if in GUI mode
                View.getSingleton().getOutputPanel().setTabFocus();
            }

            // WSDL file parsing.
            WSDLParser parser = createWSDLParser(true);
            final String path = file.getAbsolutePath();
            Definitions wsdl = parser.parse(path);
            parseWSDL(wsdl, true, maxMessages, user);

        } catch (ResourceDownloadException rde) {
            String exMsg =
                    Constant.messages.getString(
                            "soap.topmenu.import.importWSDL.fail", file.getAbsolutePath());
            LOGGER.warn(exMsg);
            if (View.isInitialised()) {
                View.getSingleton().showWarningDialog(exMsg);
            }
        } catch (Exception e) {
            LOGGER.error(e.getMessage(), e);
        }
    }

    /*
     * Generates WSDL definitions from a WSDL string and then it calls parsing
     * functions.
     */
    private void parseWSDLUrl(String url, int maxMessages, User user) {
        if (url == null || url.trim().equals("")) return;
        try {
            if (View.isInitialised()) {
                // Switch to the output panel, if in GUI mode
                try {
                    View.getSingleton().getOutputPanel().setTabFocus();
                } catch (Exception e) {
                    LOGGER.debug("Could not set tab focus on Output Panel.");
                }
            }
            /* Sends a request to retrieve remote WSDL file's content. */
            HttpMessage httpRequest;
            try {
                httpRequest = new HttpMessage(new URI(url, true));
            } catch (URIException ue) {
                String uriWarn =
                        Constant.messages.getString(
                                "soap.topmenu.import.importWSDL.url.fail", url, ue.getMessage());
                LOGGER.warn(uriWarn);
                if (View.isInitialised()) {
                    View.getSingleton().showWarningDialog(uriWarn);
                }
                return;
            }
            AtomicReference<URI> effectiveUri = new AtomicReference<>();
            try {
                if (!send(createSender(user), httpRequest, effectiveUri)) {
                    if (View.isInitialised()) {
                        View.getSingleton()
                                .showWarningDialog(
                                        Constant.messages.getString(
                                                "soap.topmenu.import.importWSDL.mode.fail", url));
                    }
                    return;
                }
            } catch (IOException e) {
                LOGGER.error("Unable to send WSDL request.", e);
                return;
            }

            String content = httpRequest.getResponseBody().toString();
            if (content.trim().isEmpty()) {
                LOGGER.debug("Response from WSDL file request has no body content, url: {}", url);
            } else {
                parseWSDLContent(content, getBaseDir(effectiveUri.get()), true, maxMessages, user);
            }
        } catch (Exception e) {
            LOGGER.error("There was an error while parsing WSDL from URL. ", e);
        }
    }

    private boolean parseWSDLContent(
            String content, boolean sendMessages, int maxMessages, User user) {
        return parseWSDLContent(content, "", sendMessages, maxMessages, user);
    }

    private boolean parseWSDLContent(
            String content, String baseDir, boolean sendMessages, int maxMessages, User user) {
        if (content == null || content.trim().length() <= 0) {
            return false;
        } else {
            // WSDL parsing.
            WSDLParser parser = createWSDLParser(false);
            try {
                InputStream contentI =
                        new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));
                WSDLParserContext context = new WSDLParserContext();
                context.setInput(contentI);
                context.setBaseDir(baseDir);
                Definitions wsdl = parser.parse(context);
                contentI.close();
                parseWSDL(wsdl, sendMessages, maxMessages, user);
                return true;
            } catch (WrongGrammarException wge) {
                LOGGER.warn("Are you sure this is a WSDL? {}", wge.getMessage());
                return false;
            } catch (Exception e) {
                LOGGER.error("There was an error while parsing WSDL content. ", e);
                return false;
            }
        }
    }

    private boolean parseWSDLContent(String content) {
        return parseWSDLContent(content, true, 0, null);
    }

    /* Parses WSDL definitions and identifies endpoints and operations. */
    private void parseWSDL(Definitions wsdl, boolean sendMessages, int maxMessages, User user) {
        StringBuilder sb = new StringBuilder();
        List<Service> services = wsdl.getServices();
        keyIndex++;
        int messages = 0;

        /* Endpoint identification. */
        for (Service service : services) {
            for (Port port : service.getPorts()) {
                Binding binding = port.getBinding();
                AbstractBinding innerBinding = binding.getBinding();
                String soapPrefix = innerBinding.getPrefix();
                int soapVersion =
                        detectSoapVersion(
                                wsdl, soapPrefix); // SOAP 1.X, where X is represented by this
                // variable.
                /* If the binding is not a SOAP binding, it is ignored. */
                String style = detectStyle(innerBinding);
                if (style != null && (style.equals("document") || style.equals("rpc"))) {

                    List<BindingOperation> operations = binding.getOperations();
                    String endpointLocation = port.getAddress().getLocation();
                    sb.append("\n|-- Port detected: ")
                            .append(port.getName())
                            .append(" (")
                            .append(endpointLocation)
                            .append(")\n");

                    /* Identifies operations for each endpoint.. */
                    for (BindingOperation bindOp : operations) {
                        if (maxMessages > 0 && messages >= maxMessages) {
                            printOutput(sb);
                            return;
                        }
                        sb.append("|\t|-- SOAP 1.")
                                .append(soapVersion)
                                .append(" Operation: ")
                                .append(bindOp.getName());
                        /* Adds this operation to the global operations chart. */
                        recordOperation(keyIndex, bindOp);
                        /* Identifies operation's parameters. */
                        List<Part> requestParts = detectParameters(wsdl, bindOp);
                        /* Set values to parameters. */
                        HashMap<String, String> formParams = new HashMap<>();
                        for (Part part : requestParts) {
                            Element element = part.getElement();
                            if (element != null) {
                                formParams.putAll(fillParameters(element, null));
                            }
                        }
                        /* Connection test for each operation. */
                        /* Basic message creation. */
                        SOAPMsgConfig soapConfig =
                                new SOAPMsgConfig(wsdl, soapVersion, formParams, port, bindOp);
                        lastConfig = soapConfig;
                        HttpMessage requestMessage = createSoapRequest(soapConfig);
                        if (requestMessage != null) {
                            messages++;
                        }
                        if (sendMessages) sendSoapRequest(requestMessage, sb, user);
                    } // bindingOperations loop
                } // Binding check if
            } // Ports loop
        }
        printOutput(sb);
    }

    /*
     * Detects SOAP version used in a binding, given the wsdl content and the soap
     * binding prefix.
     */
    private int detectSoapVersion(Definitions wsdl, String soapPrefix) {
        String soapNamespace = wsdl.getNamespace(soapPrefix).toString();
        if (soapNamespace.trim().equals("http://schemas.xmlsoap.org/wsdl/soap12/")) {
            return 2;
        } else {
            return 1;
        }
    }

    private String detectStyle(AbstractBinding binding) {
        try {
            String r = binding.getProperty("style").toString();
            binding.getProperty("transport");
            return r.trim();
        } catch (MissingPropertyExceptionNoStack e) {
            // It has no style or transport property, so it is not a SOAP binding.
            LOGGER.info("No style or transport property detected", e);
            return null;
        }
    }

    /* Record the given operation in the global chart. */
    private void recordOperation(int wsdlID, BindingOperation bindOp) {
        String soapActionName;
        if (bindOp.getOperation() == null) {
            // SOAP Action not defined for this operation.
            LOGGER.info("No SOAP Action defined for this operation.");
            return;
        }
        try {
            soapActionName = bindOp.getOperation().getSoapAction();
            if (table != null && !"".equals(soapActionName.trim())) {
                table.insertSoapAction(new SoapAction(wsdlID, soapActionName));
            }
        } catch (DatabaseException e) {
            LOGGER.debug("Could not add SOAP action to the database.", e);
        }
    }

    private List<Part> detectParameters(Definitions wsdl, BindingOperation bindOp) {
        for (PortType pt : wsdl.getPortTypes()) {
            for (Operation op : pt.getOperations()) {
                if (op.getName().trim().equals(bindOp.getName().trim())
                        && op.getInput() != null
                        && op.getInput().getMessage() != null) {
                    return op.getInput().getMessage().getParts();
                }
            }
        }
        return null;
    }

    private Map<String, String> fillParameters(Element element, String parent) {
        if (element.getRef() != null) {
            return fillFromRef(element, parent);
        }
        String xpath = parent != null ? parent + "/" + element.getName() : element.getName();
        HashMap<String, String> formParams = new HashMap<>();
        try {
            ComplexType ct = resolveComplexType(element);
            if (ct != null) {
                return fillFromComplexType(ct, xpath);
            }
            return fillFromSimpleOrPlainElement(element, xpath);
        } catch (RuntimeException e) {
            LOGGER.warn(
                    "There was an error when trying to parse element {} from WSDL file.",
                    element.getName(),
                    e);
        }
        return formParams;
    }

    private Map<String, String> fillFromRef(Element element, String parent) {
        try {
            Element resolved = element.getSchema().getElement(element.getRef());
            if (resolved == null) {
                LOGGER.warn("Could not resolve ref element {} from WSDL file.", element.getRef());
                return new HashMap<>();
            }
            return fillParameters(resolved, parent);
        } catch (ModelAccessException e) {
            LOGGER.warn("Could not resolve ref element {} from WSDL file.", element.getRef(), e);
            return new HashMap<>();
        }
    }

    private ComplexType resolveComplexType(Element element) {
        Object embedded = element.getEmbeddedType();
        if (embedded instanceof ComplexType) {
            return (ComplexType) embedded;
        }
        if (element.getType() == null) {
            return null;
        }
        Object resolved = element.getSchema().getType(element.getType());
        return resolved instanceof ComplexType ? (ComplexType) resolved : null;
    }

    private Map<String, String> fillFromComplexType(ComplexType ct, String xpath) {
        HashMap<String, String> formParams = new HashMap<>();
        if (ct.getSequence() != null) {
            formParams.putAll(fillFromSequence(ct.getSequence(), xpath));
        }
        Object model = ct.getModel();
        if (model instanceof ComplexContent && ((ComplexContent) model).hasExtension()) {
            Extension ext = (Extension) ((ComplexContent) model).getDerivation();
            if (ext.getBase() != null) {
                try {
                    Object baseType = ct.getSchema().getType(ext.getBase());
                    if (baseType instanceof ComplexType) {
                        formParams.putAll(fillFromComplexType((ComplexType) baseType, xpath));
                    }
                } catch (ModelAccessException e) {
                    LOGGER.warn("Could not resolve base type {} from WSDL file.", ext.getBase(), e);
                }
            }
            if (ext.getModel() instanceof Sequence) {
                formParams.putAll(fillFromSequence((Sequence) ext.getModel(), xpath));
            }
        }
        List<Attribute> attrs = ct.getAllAttributes();
        if (attrs != null) {
            for (Attribute attr : attrs) {
                String attrName = attr.getName();
                if (attrName == null) {
                    continue;
                }
                String attrType = attr.getType() != null ? attr.getType().getLocalPart() : "string";
                String attrValue = resolveAttributeValue(attr);
                formParams.putAll(
                        addParameter(xpath + "/@" + attrName, attrType, attrName, attrValue));
            }
        }
        return formParams;
    }

    private Map<String, String> fillFromSequence(Sequence seq, String xpath) {
        HashMap<String, String> formParams = new HashMap<>();
        for (Element e : seq.getElements()) {
            formParams.putAll(fillParameters(e, xpath));
        }
        for (Object particle : seq.getParticles()) {
            if (particle instanceof Choice) {
                List<Element> options = ((Choice) particle).getElements();
                if (!options.isEmpty()) {
                    formParams.putAll(fillParameters(options.get(0), xpath));
                }
            }
        }
        return formParams;
    }

    private Map<String, String> fillFromSimpleOrPlainElement(Element element, String xpath) {
        Object embedded = element.getEmbeddedType();
        SimpleType simpleType = null;
        if (embedded instanceof SimpleType) {
            simpleType = (SimpleType) embedded;
        } else if (element.getType() != null) {
            Object resolved = element.getSchema().getType(element.getType());
            if (resolved instanceof SimpleType) {
                simpleType = (SimpleType) resolved;
            }
        }
        if (simpleType != null) {
            BaseRestriction br = simpleType.getRestriction();
            if (br != null) {
                List<EnumerationFacet> enums = br.getEnumerationFacets();
                if (enums != null && !enums.isEmpty()) {
                    return addParameter(
                            xpath, "string", element.getName(), enums.get(0).getValue());
                }
                String baseType = br.getBuildInTypeName();
                if (baseType != null && !baseType.isEmpty()) {
                    return addParameter(xpath, baseType, element.getName(), null);
                }
            }
        }
        if (element.getType() != null) {
            return addParameter(
                    xpath, element.getType().getQualifiedName(), element.getName(), null);
        }
        return addParameter(xpath, "string", element.getName(), null);
    }

    private static String resolveAttributeValue(Attribute attr) {
        if (attr.getFixedValue() != null) {
            return attr.getFixedValue();
        }
        SimpleType st = attr.getSimpleType();
        if (st != null) {
            BaseRestriction br = st.getRestriction();
            if (br != null) {
                List<EnumerationFacet> enums = br.getEnumerationFacets();
                if (enums != null && !enums.isEmpty()) {
                    return enums.get(0).getValue();
                }
            }
        }
        return null;
    }

    protected HashMap<String, String> addParameter(
            String path, String paramType, String name, String value) {
        HashMap<String, String> formParams = new HashMap<>();
        LOGGER.debug("Detected parameter: {}", path);
        if (paramType.contains(":")) {
            String[] stringParts = paramType.split(":");
            paramType = stringParts[stringParts.length - 1];
        }
        /* If value is specified, it is directly set. */
        if (value != null) {
            formParams.put("xpath:/" + path, value);
            return formParams;
        }

        Map<String, String> fieldAttributes = new HashMap<>();
        fieldAttributes.put("Control Type", "TEXT");
        fieldAttributes.put("type", name);
        String valGenValue =
                valueProviderSupplier
                        .get()
                        .getValue(
                                null,
                                null,
                                name,
                                getDefaultValue(paramType),
                                Collections.emptyList(),
                                Collections.emptyMap(),
                                fieldAttributes);
        formParams.put("xpath:/" + path, valGenValue);
        return formParams;
    }

    private String getDefaultValue(String paramType) {
        return switch (paramType) {
            case "int",
                    "integer",
                    "decimal",
                    "float",
                    "double",
                    "long",
                    "short",
                    "byte",
                    "unsignedLong",
                    "unsignedInt",
                    "unsignedShort",
                    "unsignedByte",
                    "nonNegativeInteger",
                    "nonPositiveInteger" ->
                    "0";
            case "positiveInteger" -> "1";
            case "negativeInteger" -> "-1";
            case "boolean" -> "true";
            case "date" -> dateFormat("yyyy-MM-dd");
            case "dateTime" -> dateFormat("yyyy-MM-dd'T'hh:mm:ssZ");
            default -> "paramValue";
        };
    }

    private String dateFormat(String format) {
        SimpleDateFormat sdf = new SimpleDateFormat(format);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(dateSupplier.get());
    }

    /* Generates a SOAP request associated to the specified binding operation. */
    public HttpMessage createSoapRequest(SOAPMsgConfig soapConfig) {
        if (soapConfig == null || !soapConfig.isComplete()) return null;

        /* Retrieving configuration variables. */
        Definitions wsdl = soapConfig.getWsdl();
        HashMap<String, String> formParams = soapConfig.getParams();
        Port port = soapConfig.getPort();
        int soapVersion = soapConfig.getSoapVersion();
        BindingOperation bindOp = soapConfig.getBindOp();

        /* Start message crafting. */
        StringWriter writerSOAPReq = new StringWriter();

        SOARequestCreator creator =
                new SOARequestCreator(wsdl, new RequestCreator(), new MarkupBuilder(writerSOAPReq));
        creator.setBuilder(new MarkupBuilder(writerSOAPReq));
        creator.setDefinitions(wsdl);
        creator.setFormParams(formParams);
        creator.setCreator(new RequestCreator());

        try {
            Binding binding = port.getBinding();
            creator.createRequest(
                    binding.getPortType().getName(), bindOp.getName(), binding.getName());

            // LOGGER.info("[ExtensionImportWSDL] {}", writerSOAPReq);
            /* HTTP Request. */
            String endpointLocation = port.getAddress().getLocation();
            HttpMessage httpRequest = new HttpMessage(new URI(endpointLocation, true));
            /* Header. */
            HttpRequestHeader httpReqHeader = httpRequest.getRequestHeader();
            httpReqHeader.setMethod("POST");
            /* Sets headers according to SOAP version. */
            if (soapVersion == 1) {
                httpReqHeader.setHeader(HttpHeader.CONTENT_TYPE, "text/xml;charset=UTF-8");
                httpReqHeader.setHeader("SOAPAction", bindOp.getOperation().getSoapAction());
            } else if (soapVersion == 2) {
                String contentType = "application/soap+xml;charset=UTF-8";
                String action = bindOp.getOperation().getSoapAction();
                if (!action.trim().equals("")) contentType += ";action=" + action;
                httpReqHeader.setHeader(HttpHeader.CONTENT_TYPE, contentType);
            }
            httpRequest.setRequestHeader(httpReqHeader);
            httpRequest.setRequestBody(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\r\n"
                            + writerSOAPReq.getBuffer().toString());
            httpRequest.getRequestHeader().setContentLength(httpRequest.getRequestBody().length());
            return httpRequest;
        } catch (Exception e) {
            LOGGER.error(
                    "Unable to generate request for operation '{}' : {}",
                    bindOp.getName(),
                    e.getMessage(),
                    e);
            return null;
        }
    }

    /*
     * Sends a given SOAP request. File is needed to record its associated ops, and
     * stringBuilder logs the output message.
     */
    private void sendSoapRequest(HttpMessage httpRequest, StringBuilder sb, User user) {
        if (httpRequest == null) return;
        HttpRequestBody body = httpRequest.getRequestBody();
        /* Avoids connection if message has no proper body. */
        if (body == null || body.getBytes().length <= 0) return;
        /* Connection. */
        /* Send request. */
        try {
            // A blocked redirect still has the response of the request actually sent.
            if (!send(createSender(user), httpRequest)
                    && httpRequest.getResponseHeader().isEmpty()) {
                return;
            }
        } catch (IOException e) {
            LOGGER.error("Unable to communicate with SOAP server. Server may be not available.", e);
        }
        persistMessage(httpRequest);
        if (sb != null)
            sb.append(" (Status code: ")
                    .append(httpRequest.getResponseHeader().getStatusCode())
                    .append(")\n");
    }

    private static HttpSender createSender(User user) {
        HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
        sender.setUser(user);
        return sender;
    }

    private static void persistMessage(final HttpMessage message) {
        // Add the message to the history panel and sites tree
        final HistoryReference historyRef;

        try {
            historyRef =
                    new HistoryReference(
                            Model.getSingleton().getSession(),
                            HistoryReference.TYPE_ZAP_USER,
                            message);
        } catch (Exception e) {
            LOGGER.warn(e.getMessage(), e);
            return;
        }

        final ExtensionHistory extHistory =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionHistory.class);
        if (extHistory != null) {
            ThreadUtils.invokeAndWaitHandled(
                    () -> {
                        extHistory.addHistory(historyRef);
                        Model.getSingleton()
                                .getSession()
                                .getSiteTree()
                                .addPath(historyRef, message);
                        Stats.incCounter(ExtensionImportWSDL.STATS_ADDED_URLS);
                    });
        }
    }

    /* Prints output string in output panel. */
    private void printOutput(StringBuilder sb) {
        if (View.isInitialised()) {
            final String str = sb.toString();
            EventQueue.invokeLater(() -> View.getSingleton().getOutputPanel().append(str));
        }
    }

    SOAPMsgConfig getLastConfig() {
        return lastConfig;
    }

    /*
     * Creates a parser which retrieves HTTP(S) resources with ZAP, subject to the current Mode.
     * Other resources (e.g. local files) are only resolved, by the library, if allowLocal is true.
     */
    private static WSDLParser createWSDLParser(boolean allowLocal) {
        WSDLParser parser = new WSDLParser();
        parser.setResourceResolver(
                new ResourceResolver() {
                    private final ExternalResolver localResolver = new ExternalResolver();

                    public Object resolve(Object input, String baseDir) {
                        if (input instanceof InputStream ipt) {
                            try {
                                return fixUtf(ipt);
                            } catch (IOException e) {
                                throw new IllegalStateException("Failed to read WSDL resource.", e);
                            }
                        }

                        String location;
                        if (input instanceof Import imp) {
                            location = imp.getLocation();
                        } else if (input instanceof com.predic8.schema.Import schImp) {
                            location = schImp.getSchemaLocation();
                        } else if (input instanceof Include incl) {
                            location = incl.getSchemaLocation();
                        } else if (input instanceof String loc) {
                            location = loc;
                        } else if (allowLocal) {
                            return localResolver.resolve(input, baseDir);
                        } else {
                            throw new IllegalArgumentException(
                                    "Unsupported WSDL resource: " + input);
                        }

                        if (location == null || location.isBlank()) {
                            return null;
                        }

                        try {
                            URI resourceUri = null;
                            if (isHttp(location)) {
                                resourceUri = createUri(location);
                            } else if (isHttp(baseDir)) {
                                resourceUri = new URI(createUri(baseDir), createUri(location));
                            }

                            if (resourceUri == null) {
                                if (allowLocal) {
                                    return localResolver.resolve(input, baseDir);
                                }
                                throw new IllegalArgumentException(
                                        "Unable to resolve WSDL resource: " + location);
                            }

                            HttpMessage message = new HttpMessage(resourceUri);
                            HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);

                            if (!send(sender, message)) {
                                throw new IllegalStateException(
                                        "WSDL resource blocked by current mode: " + resourceUri);
                            }

                            int status = message.getResponseHeader().getStatusCode();
                            if (status != 200) {
                                throw new IllegalStateException(
                                        "Failed to retrieve WSDL resource: "
                                                + resourceUri
                                                + " (Status code: "
                                                + status
                                                + ")");
                            }

                            return fixUtf(
                                    new ByteArrayInputStream(message.getResponseBody().getBytes()));
                        } catch (IOException e) {
                            throw new IllegalStateException(
                                    "Failed to retrieve WSDL resource: " + location, e);
                        }
                    }

                    private boolean isHttp(String value) {
                        return value != null
                                && (value.regionMatches(true, 0, "http:", 0, 5)
                                        || value.regionMatches(true, 0, "https:", 0, 6));
                    }
                });
        return parser;
    }
}
