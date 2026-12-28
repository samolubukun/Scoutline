package authscan

import (
	"errors"
	"log/slog"
	"net/http"

	"scoutline/internal/app"
)

// Routes returns the login API, for server.Server.Extra (which requires a
// signed-in user for each). inUse says whether a scan uses a login, so it
// cannot be deleted. No route ever answers with a secret.
//
//	GET    /api/v1/credentials       enrolled credentials, without secrets
//	POST   /api/v1/credentials       add (no id) or update a credential (Input)
//	DELETE /api/v1/credentials/{id}  remove a credential not in use
func (v *Vault) Routes(inUse func(id string) bool) map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"GET /api/v1/credentials": func(w http.ResponseWriter, r *http.Request) {
			app.WriteJSON(w, v.List())
		},
		"POST /api/v1/credentials": func(w http.ResponseWriter, r *http.Request) {
			var in Input
			if !app.ReadJSON(w, r, &in) {
				return
			}
			info, err := v.Save(in, app.User(r))
			if err != nil {
				writeVaultErr(w, err)
				return
			}
			slog.Info("credential saved", "user", app.User(r), "id", info.ID, "name", info.Name,
				"kind", info.Kind, "username", info.Username, "auth", info.Auth, "new_id", in.ID == "",
				"secret_changed", in.PrivateKey != "" || in.Password != "",
				"passphrase_changed", in.Passphrase != "" || in.ClearPassphrase)
			app.WriteJSON(w, info)
		},
		"DELETE /api/v1/credentials/{id}": func(w http.ResponseWriter, r *http.Request) {
			info, err := v.Delete(r.PathValue("id"), inUse)
			if err != nil {
				writeVaultErr(w, err)
				return
			}
			slog.Info("credential removed", "user", app.User(r), "id", info.ID, "name", info.Name,
				"kind", info.Kind, "username", info.Username)
			app.WriteJSON(w, map[string]string{"removed": info.ID})
		},
	}
}

func writeVaultErr(w http.ResponseWriter, err error) {
	var in *InputError
	switch {
	case errors.As(err, &in):
		app.WriteErr(w, http.StatusBadRequest, in.Msg)
	case errors.Is(err, ErrNotFound):
		app.WriteErr(w, http.StatusNotFound, "no such login; reload the page")
	case errors.Is(err, ErrInUse):
		app.WriteErr(w, http.StatusConflict, err.Error())
	default:
		slog.Error("saving the logins failed", "err", err)
		app.WriteErr(w, http.StatusInternalServerError, "the logins could not be saved; see the server log")
	}
}
