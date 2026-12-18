// Package winsc drives a token through Windows' smart card key storage
// provider: the token's own minidriver (installed with its middleware,
// or Windows') makes the key pair on the token and writes the
// certificate next to it. It implements scenroll.Token (Windows only).
package winsc
