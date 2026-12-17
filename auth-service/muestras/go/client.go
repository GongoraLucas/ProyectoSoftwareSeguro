package samples

import (
    "crypto/tls"
    "net/http"
)

func NewClient() *http.Client {
    transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
    return &http.Client{Transport: transport}
}
