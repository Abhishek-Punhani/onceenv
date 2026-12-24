package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

const sharePrefix = "onceenv-share1:"

type shareBody struct {
	From   string            `json:"from"` // sender ID
	To     string            `json:"to"`   // recipient ID, so the text cannot be passed on as if meant for someone else
	Time   time.Time         `json:"time"`
	Values map[string]string `json:"values"`
}

type shareEnvelope struct {
	Body string       `json:"body"`
	Sig  identity.Sig `json:"sig"`
}

// Share encrypts values to one verified contact. The text is safe to send over
// any chat: only the recipient can open it, and they can check who sent it.
func (a *App) Share(to *identity.Public, values map[string]string) (string, error) {
	me, err := a.Me()
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(shareBody{From: me.ID(), To: to.ID(), Time: time.Now().UTC(), Values: values})
	if err != nil {
		return "", err
	}
	sig, err := a.Store.Data().Identity.Sign("share", body)
	if err != nil {
		return "", err
	}
	env, err := json.Marshal(shareEnvelope{string(body), sig})
	if err != nil {
		return "", err
	}
	ct, err := identity.Seal(env, to)
	if err != nil {
		return "", err
	}
	return sharePrefix + base64.RawURLEncoding.EncodeToString(ct), nil
}

// Received is an opened share.
type Received struct {
	From   string
	Time   time.Time
	Values map[string]string
}

// Receive opens a share and checks that a verified contact sent it to this user.
func (a *App) Receive(text string) (*Received, error) {
	text = strings.Join(strings.Fields(text), "")
	if !strings.HasPrefix(text, sharePrefix) {
		return nil, errors.New("this is not a onceenv share (it starts with " + sharePrefix + ")")
	}
	ct, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, sharePrefix))
	if err != nil {
		return nil, errors.New("the text is damaged: copy all of it")
	}
	d := a.Store.Data()
	raw, err := d.Identity.Open(ct)
	if err != nil {
		return nil, err
	}
	var env shareEnvelope
	var body shareBody
	if json.Unmarshal(raw, &env) != nil || json.Unmarshal([]byte(env.Body), &body) != nil {
		return nil, errors.New("the text is damaged")
	}
	me, err := a.Me()
	if err != nil {
		return nil, err
	}
	if body.To != me.ID() {
		return nil, errors.New("this was written for someone else")
	}
	for name, s := range d.Contacts {
		p, err := identity.Parse(s)
		if err != nil || p.ID() != body.From {
			continue
		}
		if err := p.Verify("share", []byte(env.Body), env.Sig); err != nil {
			return nil, fmt.Errorf("the signature is wrong: %w", err)
		}
		for k, v := range body.Values {
			if err := errors.Join(checkKey(k), CleanValue(v)); err != nil {
				return nil, err
			}
		}
		return &Received{From: name, Time: body.Time, Values: body.Values}, nil
	}
	return nil, fmt.Errorf("the sender (fingerprint %s) is not one of your verified contacts: add them first with `onceenv contact add`",
		identity.Fingerprint(body.From))
}
