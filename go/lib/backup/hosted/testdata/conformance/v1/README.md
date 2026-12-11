# Protocol v1 conformance vectors, the client's side

The response vectors of ADR-0040, for varlatchd's decoders.
Each file is one vector; every case is one answer and how the client takes
it. `vectors_test.go` replays every case through the client over TLS.

- `responses/E1.json` is the service's file, copied here unchanged:
  the service's own tests hold its errors to the same table.
- The other files are generated from the tables in `vectors_test.go`, never
  edited by hand:

  ```sh
  go test ./lib/backup/hosted -run TestGenerateVectors -update
  ```

Placeholders stand for runtime values, so no file holds a credential:
`{{deliveryCredential}}`, `{{origin}}` (the test service's origin) and
`{{date+N}}` (the host's clock plus N seconds, as an HTTP date).

`vectors_delivery_test.go` generates the delivery's and the recovery's
answers (P3 to P10, P12, C6, C7, C9, L3-listing, L4 and L5); `{{ts+N}}` is
the host's clock plus N seconds in T1's form. The listing's rules across
pages (L4) are tested with a paging server (`TestListingAcrossPages`).

`downloads/` holds the download bounds (C7's download row,
P10's transfer rules, and the version a download is bound to: the presigned
URL's `versionId` and the answer's `x-amz-version-id`): each case is what the storage serves for a presigned
GET and what the client expects, replayed through `Storage.Fetch` by
`vectors_download_test.go`, and generated from its table:

```sh
go test ./lib/backup/hosted -run TestGenerateDownloadVectors -update
```
