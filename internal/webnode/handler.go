package webnode

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Request/response shapes for /web/* (plain JSON, not proto — see
// package doc: the frozen M3 contract is untouched).

type registerBeginRequest struct {
	Name string `json:"name"`
}

type registerBeginResponse struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rp_id"`
	Origin    string `json:"origin"`
	UserID    string `json:"user_id"` // base64url; stable per daemon ("nexus-web-node")
}

type registerFinishRequest struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
	} `json:"response"`
}

type authBeginResponse struct {
	Challenge        string   `json:"challenge"`
	RPID             string   `json:"rp_id"`
	AllowCredentials []string `json:"allow_credentials"`
}

type authFinishRequest struct {
	ID       string `json:"id"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

type sessionResponse struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_unix"`
	Via       string `json:"via"`
}

// ServeHTTP routes /web/* and /svc/*.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/web/session/exchange":
		h.handleSessionExchange(w, r)
	case p == "/web/session/me":
		h.handleSessionMe(w, r)
	case p == "/web/session/revoke":
		h.handleSessionRevoke(w, r)
	case p == "/web/passkey/register/begin":
		h.handlePasskeyRegisterBegin(w, r)
	case p == "/web/passkey/register/finish":
		h.handlePasskeyRegisterFinish(w, r)
	case p == "/web/passkey/list":
		h.handlePasskeyList(w, r)
	case p == "/web/passkey/revoke":
		h.handlePasskeyRevoke(w, r)
	case p == "/web/passkey/auth/begin":
		h.handlePasskeyAuthBegin(w, r)
	case p == "/web/passkey/auth/finish":
		h.handlePasskeyAuthFinish(w, r)
	case p == "/web/services":
		h.handleServices(w, r)
	case p == "/web/services/publish":
		h.handleServicePublish(w, r)
	case p == "/web/services/revoke":
		h.handleServiceRevoke(w, r)
	case p == "/web/network":
		h.handleNetwork(w, r)
	case p == "/svc" || strings.HasPrefix(p, "/svc/"):
		h.handleServiceProxy(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return true
}

func (h *Handler) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if !h.authorize(r) {
		writeErr(w, http.StatusUnauthorized, "missing or invalid session or loopback token")
		return false
	}
	return true
}

// --- sessions (R28/R32) ---

// handleSessionExchange mints a web session from the R158 loopback
// token (the `nexus ui` bootstrap). The loopback token is accepted
// only as a header here — never logged, never echoed back.
func (h *Handler) handleSessionExchange(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) {
		return
	}
	tok := r.Header.Get("X-Nexus-Loopback-Token")
	if tok == "" || !h.cfg.ValidLoopback(tok) {
		writeErr(w, http.StatusUnauthorized, "missing or invalid loopback token")
		return
	}
	s, err := h.Mint("loopback")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not mint session")
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{Token: s.Token, ExpiresAt: s.ExpiresAt.Unix(), Via: s.Via})
}

func (h *Handler) handleSessionMe(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) {
		return
	}
	s := h.SessionInfo(h.sessionTokenFrom(r))
	if s == nil {
		writeErr(w, http.StatusUnauthorized, "no live session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":        true,
		"via":          s.Via,
		"created_unix": s.CreatedAt.Unix(),
		"expires_unix": s.ExpiresAt.Unix(),
	})
}

// handleSessionRevoke ends a session (R32: closing the page leaves).
// The token arrives in the JSON body because a pagehide beacon
// cannot set headers; a header token is accepted too. Unknown
// tokens still answer 200 — revoke is best-effort.
func (h *Handler) handleSessionRevoke(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) {
		return
	}
	tok := h.sessionTokenFrom(r)
	if tok == "" {
		var body struct {
			Token string `json:"token"`
		}
		if err := decodeJSON(r, &body); err == nil {
			tok = bearerToken(body.Token)
		}
	}
	h.Revoke(tok)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

// --- passkeys (R29) ---

func (h *Handler) ceremonyOrigin(r *http.Request) (origin, rpID string) {
	origin = originOf(r.Header.Get("Origin"), r.Host)
	return origin, rpIDFromOrigin(origin)
}

func (h *Handler) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) || !h.requireAuth(w, r) {
		return
	}
	origin, rpID := h.ceremonyOrigin(r)
	if rpID == "" {
		writeErr(w, http.StatusBadRequest, "cannot derive RP ID from origin")
		return
	}
	ch, err := h.passkeys.newChallenge("register", rpID, origin)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not mint challenge")
		return
	}
	writeJSON(w, http.StatusOK, registerBeginResponse{
		Challenge: ch,
		RPID:      rpID,
		Origin:    origin,
		UserID:    b64url.EncodeToString([]byte("nexus-web-node")),
	})
}

func (h *Handler) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) || !h.requireAuth(w, r) {
		return
	}
	var req registerFinishRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	// The challenge is recovered from clientDataJSON (the client
	// echoes it); the pending record is keyed by the same value.
	var cd clientData
	rawCD, err := b64url.DecodeString(req.Response.ClientDataJSON)
	if err != nil || json.Unmarshal(rawCD, &cd) != nil {
		writeErr(w, http.StatusBadRequest, "clientDataJSON is not valid")
		return
	}
	p, ok := h.passkeys.takeChallenge(cd.Challenge, "register")
	if !ok {
		writeErr(w, http.StatusBadRequest, "challenge expired or unknown (re-start registration)")
		return
	}
	cred, err := h.verifyRegistration(req, cd.Challenge, p)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.passkeys.add(cred); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not store credential")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": cred.ID, "name": cred.Name})
}

func (h *Handler) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) || !h.requireAuth(w, r) {
		return
	}
	creds := h.passkeys.list()
	out := make([]map[string]any, 0, len(creds))
	for _, c := range creds {
		out = append(out, map[string]any{
			"id": c.ID, "name": c.Name, "alg": c.Alg,
			"sign_count": c.SignCount, "created_unix": c.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

func (h *Handler) handlePasskeyRevoke(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) || !h.requireAuth(w, r) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.ID == "" {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	found, err := h.passkeys.remove(req.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not revoke credential")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "unknown credential")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (h *Handler) handlePasskeyAuthBegin(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) {
		return
	}
	origin, rpID := h.ceremonyOrigin(r)
	if rpID == "" {
		writeErr(w, http.StatusBadRequest, "cannot derive RP ID from origin")
		return
	}
	ch, err := h.passkeys.newChallenge("auth", rpID, origin)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not mint challenge")
		return
	}
	ids := make([]string, 0)
	for _, c := range h.passkeys.list() {
		ids = append(ids, c.ID)
	}
	writeJSON(w, http.StatusOK, authBeginResponse{Challenge: ch, RPID: rpID, AllowCredentials: ids})
}

func (h *Handler) handlePasskeyAuthFinish(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) {
		return
	}
	var req authFinishRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	rawCD, err := b64url.DecodeString(req.Response.ClientDataJSON)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "clientDataJSON is not base64url")
		return
	}
	var cd clientData
	if err := json.Unmarshal(rawCD, &cd); err != nil {
		writeErr(w, http.StatusBadRequest, "clientDataJSON is not valid")
		return
	}
	p, ok := h.passkeys.takeChallenge(cd.Challenge, "auth")
	if !ok {
		writeErr(w, http.StatusBadRequest, "challenge expired or unknown (re-start login)")
		return
	}
	if _, err := h.verifyAssertion(req, cd.Challenge, p); err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	s, err := h.Mint("passkey")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not mint session")
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{Token: s.Token, ExpiresAt: s.ExpiresAt.Unix(), Via: s.Via})
}

// --- services with groups (R159) ---

func (h *Handler) handleServices(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) || !h.requireAuth(w, r) {
		return
	}
	if h.cfg.ListLocalServices == nil {
		writeErr(w, http.StatusServiceUnavailable, "service listing is not wired on this daemon")
		return
	}
	svcs, err := h.cfg.ListLocalServices()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": svcs})
}

func (h *Handler) handleServicePublish(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) || !h.requireAuth(w, r) {
		return
	}
	if h.cfg.PublishService == nil {
		writeErr(w, http.StatusServiceUnavailable, "service publishing is not wired on this daemon")
		return
	}
	var req ServiceInfo
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	full, err := h.cfg.PublishService(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": full})
}

func (h *Handler) handleServiceRevoke(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) || !h.requireAuth(w, r) {
		return
	}
	if h.cfg.RevokeService == nil {
		writeErr(w, http.StatusServiceUnavailable, "service revocation is not wired on this daemon")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	if err := h.cfg.RevokeService(r.Context(), req.Name); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

// --- network parameters (R157) ---

func (h *Handler) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) || !h.requireAuth(w, r) {
		return
	}
	if h.cfg.Network == nil {
		writeErr(w, http.StatusServiceUnavailable, "network info is not wired on this daemon")
		return
	}
	writeJSON(w, http.StatusOK, h.cfg.Network())
}
