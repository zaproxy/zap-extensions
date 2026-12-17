## JavaScript Lexer

The JavaScript lexer used in this add-on is generated using ANTLR with their [JavaScript grammar](https://github.com/antlr/grammars-v4/tree/ba8d2be62001a6e10a65c95c4fe9f47a1d47002b/javascript/javascript).

The following files were copied from the referenced repository:
 - [`JavaScriptLexerBase.java`](src/main/java/org/zaproxy/zap/extension/pscanrules/antlr/JavaScriptLexerBase.java);
 - [`JavaScriptLexer.g4`](src/main/antlr/org/zaproxy/zap/extension/pscanrules/antlr/JavaScriptLexer.g4);

The lexer is automatically generated when the code is compiled through the [`antlr` Gradle plugin](https://docs.gradle.org/current/userguide/antlr_plugin.html).
