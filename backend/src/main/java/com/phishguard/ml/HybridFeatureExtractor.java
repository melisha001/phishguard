package com.phishguard.ml;

import com.phishguard.analyzer.PlaywrightBehaviorAnalyzer;
import com.phishguard.analyzer.SafeWebContentAnalyzer;
import com.phishguard.analyzer.SslAndDomainAnalyzer;
import com.phishguard.analyzer.UrlLexicalAnalyzer;
import java.net.URI;
import java.util.*;

/**
 * Shared feature extractor used identically for both Phase 5 dataset training and live inference.
 */
public final class HybridFeatureExtractor {

    private HybridFeatureExtractor() {}

    public static final List<String> STATIC_FEATURES = List.of(
        "url_length", "dot_count", "has_https", "is_ip_host",
        "has_suspicious_words", "special_char_count", "subdomain_count", "is_shortener"
    );

    public static final List<String> DYNAMIC_FEATURES = List.of(
        "redirect_count", "cross_domain_redirects", "popup_count", "unexpected_redirect_count",
        "click_hijack_overlay", "external_protocol_trigger", "has_password_form",
        "js_injected_form", "external_form_destination", "third_party_domain_count",
        "hidden_iframe_count", "page_text_length", "brand_mismatch", "domain_age_days", "ssl_valid"
    );

    public record HybridFeatures(
        // Static (8)
        int urlLength,
        int dotCount,
        int hasHttps,
        int isIpHost,
        int hasSuspiciousWords,
        int specialCharCount,
        int subdomainCount,
        int isShortener,
        // Dynamic + Domain (15)
        int redirectCount,
        int crossDomainRedirects,
        int popupCount,
        int unexpectedRedirectCount,
        int clickHijackOverlay,
        int externalProtocolTrigger,
        int hasPasswordForm,
        int jsInjectedForm,
        int externalFormDestination,
        int thirdPartyDomainCount,
        int hiddenIframeCount,
        int pageTextLength,
        int brandMismatch,
        int domainAgeDays,
        int sslValid
    ) {
        public double[] toStaticArray() {
            return new double[]{
                urlLength, dotCount, hasHttps, isIpHost,
                hasSuspiciousWords, specialCharCount, subdomainCount, isShortener
            };
        }

        public double[] toHybridArray() {
            return new double[]{
                urlLength, dotCount, hasHttps, isIpHost,
                hasSuspiciousWords, specialCharCount, subdomainCount, isShortener,
                redirectCount, crossDomainRedirects, popupCount, unexpectedRedirectCount,
                clickHijackOverlay, externalProtocolTrigger, hasPasswordForm,
                jsInjectedForm, externalFormDestination, thirdPartyDomainCount,
                hiddenIframeCount, pageTextLength, brandMismatch, domainAgeDays, sslValid
            };
        }
    }

    public static HybridFeatures extract(
        String url,
        UrlLexicalAnalyzer.LexicalAnalysisResult lex,
        SafeWebContentAnalyzer.WebContentResult web,
        PlaywrightBehaviorAnalyzer.DynamicBehaviorResult dyn,
        SslAndDomainAnalyzer.SslAnalysisResult ssl,
        int domainAgeDays
    ) {
        int redirectCount = Math.max(web != null ? web.redirectCount() : 0, dyn != null ? dyn.redirectCount() : 0);
        int crossDomain = dyn != null ? dyn.crossDomainRedirectCount() : 0;
        int popupCount = dyn != null ? dyn.popupCount() : 0;

        int unexpectedRedirectCount = 0;
        int clickHijack = (dyn != null && dyn.clickHijackOverlayDetected()) ? 1 : 0;
        int extProto = 0;
        if (dyn != null && dyn.evidenceEvents() != null) {
            for (var ev : dyn.evidenceEvents()) {
                if ("UNEXPECTED_REDIRECT".equals(ev.type()) || "UNEXPECTED_POPUP".equals(ev.type()) || "JS_NAVIGATION".equals(ev.type())) {
                    unexpectedRedirectCount++;
                }
                if ("EXTERNAL_PROTOCOL_HANDLER_TRIGGER".equals(ev.type())) {
                    extProto = 1;
                }
            }
        }

        int hasPwd = ((web != null && web.hasPasswordFields()) || (dyn != null && dyn.dynamicPasswordFieldCount() > 0)) ? 1 : 0;
        int jsInjected = (dyn != null && dyn.jsInjectedFormDetected()) ? 1 : 0;
        int extForm = ((web != null && web.hasExternalFormActions()) || (dyn != null && !dyn.dynamicExternalFormDestinations().isEmpty())) ? 1 : 0;
        int thirdParty = dyn != null ? dyn.thirdPartyDomainCount() : 0;
        int hiddenIframe = dyn != null ? dyn.hiddenIframeCount() : 0;
        int textLen = (web != null && web.normalizedText() != null) ? web.normalizedText().length() : 0;
        int brandMismatch = (web != null && web.warnings().stream().anyMatch(w -> w.startsWith("Brand mismatch:"))) ? 1 : 0;
        int sslOk = (ssl != null && ssl.sslValid()) ? 1 : 0;

        return new HybridFeatures(
            lex.urlLength(),
            lex.dotCount(),
            lex.hasHttps() ? 1 : 0,
            lex.hasIpAddress() ? 1 : 0,
            !lex.matchedSuspiciousKeywords().isEmpty() ? 1 : 0,
            lex.specialCharCount(),
            lex.subdomainCount(),
            lex.isShortener() ? 1 : 0,
            redirectCount,
            crossDomain,
            popupCount,
            unexpectedRedirectCount,
            clickHijack,
            extProto,
            hasPwd,
            jsInjected,
            extForm,
            thirdParty,
            hiddenIframe,
            textLen,
            brandMismatch,
            domainAgeDays,
            sslOk
        );
    }

    public static String toHostOnlyUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) return rawUrl;
        try {
            URI u = URI.create(rawUrl.contains("://") ? rawUrl.trim() : "https://" + rawUrl.trim());
            String scheme = u.getScheme() != null ? u.getScheme() : "https";
            String host = u.getHost() != null ? u.getHost() : "";
            return scheme + "://" + host + "/";
        } catch (Exception e) {
            return rawUrl;
        }
    }

    public static String extractRegistrableDomain(String rawUrl) {
        try {
            URI u = URI.create(rawUrl.contains("://") ? rawUrl.trim() : "https://" + rawUrl.trim());
            String host = u.getHost() != null ? u.getHost().toLowerCase(Locale.ROOT) : "";
            if (host.startsWith("www.")) host = host.substring(4);
            String[] parts = host.split("\\.");
            if (parts.length <= 2) return host;
            return parts[parts.length - 2] + "." + parts[parts.length - 1];
        } catch (Exception e) {
            return "";
        }
    }
}
