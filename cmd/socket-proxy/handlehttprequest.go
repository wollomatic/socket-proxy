package main

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"

	"github.com/wollomatic/socket-proxy/internal/config"
)

// handleHTTPRequest checks if the request is allowed and sends it to the proxy.
// Otherwise, it returns a "405 Method Not Allowed" or a "403 Forbidden" error.
// In case of an error, it returns a 500 Internal Server Error.
func handleHTTPRequest(w http.ResponseWriter, r *http.Request) {
	allowList, ok := determineAllowList(r)
	if !ok {
		communicateBlockedRequest(w, r, "forbidden IP", http.StatusForbidden)
		return
	}

	serveWithAllowList(w, r, allowList)
}

// serveWithAllowList checks the request against the given allowlist and,
// if allowed, sends it to the proxy.
func serveWithAllowList(w http.ResponseWriter, r *http.Request, allowList config.AllowList) {
	allowed, exists := allowList.AllowedRequests[r.Method]
	if !exists { // method not in map -> not allowed
		communicateBlockedRequest(w, r, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !matchURL(allowed, r.URL.Path) { // path does not match regex -> not allowed
		communicateBlockedRequest(w, r, "path not allowed", http.StatusForbidden)
		return
	}

	// Whatever the allowlist says, nobody may mount the socket directories: with a socket in hand,
	// a client would be using somebody else's allowlist. Volumes of other containers are refused too,
	// because they bring along that container's mount of its socket directory.
	if socketMountGuard != nil {
		if err := checkMountSources(r, socketMountGuard.check); err != nil {
			communicateBlockedRequest(w, r, "bind mount restriction: "+err.Error(), mountCheckStatus(err))
			return
		}
	}

	// check bind mount restrictions
	if err := checkBindMountRestrictions(allowList.AllowedBindMounts, r); err != nil {
		communicateBlockedRequest(w, r, "bind mount restriction: "+err.Error(), mountCheckStatus(err))
		return
	}

	// finally, log and proxy the request
	slog.Debug("allowed request", "method", r.Method, "URL", r.URL, "client", r.RemoteAddr) // #nosec G706 - structured logging (slog) safely encodes values
	// Docker streams the build response while still reading the request body
	// (BuildKit build context); HTTP/1 handlers are half-duplex by default.
	_ = http.NewResponseController(w).EnableFullDuplex()
	socketProxy.ServeHTTP(w, r) // #nosec G704 - Request target is always the specified socket
}

func matchURL(allowedURIs []*regexp.Regexp, requestURI string) bool {
	for _, allowedURI := range allowedURIs {
		if allowedURI.MatchString(requestURI) {
			return true
		}
	}
	return false
}

// return the relevant allowlist
func determineAllowList(r *http.Request) (config.AllowList, bool) {
	if cfg.ProxySocketEndpoint == "" { // do not perform this check if we proxy to a unix socket
		// Get the client IP address from the remote address string
		clientIPStr, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			slog.Warn("cannot get valid IP address from request", "reason", err, "method", r.Method, "URL", r.URL, "client", r.RemoteAddr) // #nosec G706 - structured logging (slog) safely encodes values
			return config.AllowList{}, false
		}

		// If applicable, get the non-default allowlist corresponding to the client IP address
		if cfg.ProxyContainerName != "" {
			allowList, found := cfg.AllowLists.FindByIP(clientIPStr)
			if found {
				return allowList, true
			}
		}

		// Check if client is allowed for the default allowlist:
		allowedIP, err := isAllowedClient(clientIPStr)
		if err != nil {
			slog.Warn("cannot get valid IP address for client allowlist check", "reason", err, "method", r.Method, "URL", r.URL, "client", r.RemoteAddr) // #nosec G706 - structured logging (slog) safely encodes values
		}
		if !allowedIP {
			// A container can send its first request before Docker's start event has
			// updated the per-container allowlist. Refresh it once before denying
			// the request, while still failing closed if Docker cannot be queried.
			if cfg.ProxyContainerName != "" {
				refreshedAllowLists, err := cfg.RefreshAllowLists(r.Context())
				if err != nil {
					slog.Warn("failed to refresh per-container allowlists", "error", err)
				} else if allowList, found := refreshedAllowLists.FindByIP(clientIPStr); found {
					return allowList, true
				}
			}
			return config.AllowList{}, false
		}
	}

	return cfg.AllowLists.Default, true
}

// isAllowedClient checks if the given remote address is allowed to connect to the proxy.
// The IP address is extracted from a RemoteAddr string (the part before the colon).
func isAllowedClient(clientIPStr string) (bool, error) {
	// Parse the IP address
	clientIP := net.ParseIP(clientIPStr)
	if clientIP == nil {
		return false, errors.New("invalid IP format")
	}

	for _, allowFromItem := range cfg.AllowFrom {

		// first try to handle as an CIDR
		_, allowedIPNet, err := net.ParseCIDR(allowFromItem)
		if err == nil {
			// AllowFrom is a valid CIDR, so check if IP address is in allowed network
			if allowedIPNet.Contains(clientIP) {
				return true, nil
			}
			continue
		}

		// AllowFrom is not a valid CIDR, so try to resolve it via DNS
		// We intentionally do not cache the DNS lookups.
		// In our use case, the resolver should be a local service, and we don't want to cause DNS caching errors.
		ips, err := net.LookupIP(allowFromItem)
		if err != nil {
			slog.Warn("error looking up allowed client hostname", "hostname", allowFromItem, "error", err.Error())
		}
		for _, ip := range ips {
			// Check if the IP address is one of the resolved IPs
			if ip.Equal(clientIP) {
				return true, nil
			}
		}
	}

	// If we get here, the IP address is not allowed
	return false, nil
}

// sendHTTPError sends an HTTP error with the given status code.
func sendHTTPError(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}

// communicateBlockedRequest logs a blocked request and sends a HTTP error.
func communicateBlockedRequest(w http.ResponseWriter, r *http.Request, reason string, status int) {
	slog.Warn("blocked request", "reason", reason, "method", r.Method, "URL", r.URL, "client", r.RemoteAddr, "response", status) // #nosec G706 - structured logging (slog) safely encodes values
	sendHTTPError(w, status)
}

// mountCheckStatus is the HTTP status for a request that the mount checks refused.
func mountCheckStatus(err error) int {
	if errors.Is(err, errBodyTooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusForbidden
}
