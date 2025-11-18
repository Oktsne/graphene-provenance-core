;; graphene-authenticity-core
;; Error response codes for transaction validation
(define-constant ERR_ONLY_ADMIN_ACCESS (err u400))
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_DUPLICATE (err u402))
(define-constant ERR_INVALID_INPUT (err u403))
(define-constant ERR_LIMIT_BREACH (err u404))
(define-constant ERR_ACCESS_FORBIDDEN (err u405))
(define-constant ERR_PRINCIPAL_CLASH (err u406))
(define-constant ERR_METADATA_MALFORMED (err u407))
(define-constant ERR_INSUFFICIENT_RIGHTS (err u408))
(define-constant ERR_RESOURCE_LOCKED (err u400))

;; Primary contract deployer
(define-constant platform-owner tx-sender)

;; Sequential record identifier
(define-data-var total-records-registered uint u0)

;; Permission control structure
(define-map authorization-matrix
  { record-key: uint, accessor-principal: principal }
  { access-granted: bool }
)

;; Primary data repository
(define-map provenance-records
  { record-key: uint }
  {
    asset-designation: (string-ascii 64),
    custodian-principal: principal,
    quantity-value: uint,
    genesis-block: uint,
    metadata-notes: (string-ascii 128),
    attribute-labels: (list 10 (string-ascii 32))
  }
)

;; Retrieve quantity from storage
(define-private (get-record-quantity (record-key uint))
  (default-to u0
    (get quantity-value
      (map-get? provenance-records { record-key: record-key })
    )
  )
)

;; Verify record presence
(define-private (record-exists-check (record-key uint))
  (is-some (map-get? provenance-records { record-key: record-key }))
)

;; Validate custodian authority
(define-private (verify-custodian-rights (record-key uint) (custodian-principal principal))
  (match (map-get? provenance-records { record-key: record-key })
    record-content (is-eq (get custodian-principal record-content) custodian-principal)
    false
  )
)

;; Individual label validation
(define-private (check-label-format (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Complete label set validation
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter check-label-format labels)) (len labels))
  )
)

;; Register new provenance record
(define-public (register-provenance-entry 
  (asset-designation (string-ascii 64))
  (quantity-value uint)
  (metadata-notes (string-ascii 128))
  (attribute-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-key (+ (var-get total-records-registered) u1))
    )
    (asserts! (> (len asset-designation) u0) ERR_INVALID_INPUT)
    (asserts! (< (len asset-designation) u65) ERR_INVALID_INPUT)
    (asserts! (> quantity-value u0) ERR_LIMIT_BREACH)
    (asserts! (< quantity-value u1000000000) ERR_LIMIT_BREACH)
    (asserts! (> (len metadata-notes) u0) ERR_INVALID_INPUT)
    (asserts! (< (len metadata-notes) u129) ERR_INVALID_INPUT)
    (asserts! (validate-label-set attribute-labels) ERR_METADATA_MALFORMED)

    (map-insert provenance-records
      { record-key: next-record-key }
      {
        asset-designation: asset-designation,
        custodian-principal: tx-sender,
        quantity-value: quantity-value,
        genesis-block: block-height,
        metadata-notes: metadata-notes,
        attribute-labels: attribute-labels
      }
    )

    (map-insert authorization-matrix
      { record-key: next-record-key, accessor-principal: tx-sender }
      { access-granted: true }
    )

    (var-set total-records-registered next-record-key)
    (ok next-record-key)
  )
)

;; Integrity assessment routine
(define-private (perform-integrity-check 
  (record-key uint) 
  (check-state { records-examined: uint, anomalies-found: uint, threshold-maximum: uint, upper-boundary: uint })
)
  (if (> record-key (get upper-boundary check-state))
    check-state
    (let
      (
        (record-content (map-get? provenance-records { record-key: record-key }))
      )
      (match record-content
        found-record
        (let
          (
            (qty (get quantity-value found-record))
            (block-created (get genesis-block found-record))
            (anomaly-detected (or 
              (> qty (get threshold-maximum check-state))
              (< block-created (- block-height u1000))
              (< (len (get asset-designation found-record)) u5)
            ))
          )
          { 
            records-examined: (+ (get records-examined check-state) u1),
            anomalies-found: (if anomaly-detected 
              (+ (get anomalies-found check-state) u1)
              (get anomalies-found check-state)),
            threshold-maximum: (get threshold-maximum check-state),
            upper-boundary: (get upper-boundary check-state)
          }
        )
        { 
          records-examined: (+ (get records-examined check-state) u1),
          anomalies-found: (+ (get anomalies-found check-state) u1),
          threshold-maximum: (get threshold-maximum check-state),
          upper-boundary: (get upper-boundary check-state)
        }
      )
    )
  )
)

;; Multi-stage verification protocol
(define-public (conduct-staged-verification 
  (record-key uint)
  (verification-code uint)
  (anticipated-quantity-band uint)
)
  (let
    (
      (record-content (unwrap! (map-get? provenance-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
      (stored-quantity (get quantity-value record-content))
      (record-custodian (get custodian-principal record-content))
      (block-created (get genesis-block record-content))
      (computed-digest (+ record-key stored-quantity block-height))
    )
    (asserts! (record-exists-check record-key) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-custodian tx-sender) ERR_ACCESS_FORBIDDEN)

    (asserts! (> verification-code u0) ERR_INVALID_INPUT)
    (asserts! (< verification-code u999999) ERR_INVALID_INPUT)
    (asserts! (> anticipated-quantity-band u0) ERR_LIMIT_BREACH)

    (asserts! 
      (and 
        (>= stored-quantity (- anticipated-quantity-band u1000))
        (<= stored-quantity (+ anticipated-quantity-band u1000))
      ) 
      ERR_LIMIT_BREACH
    )

    (asserts! (> block-height block-created) ERR_INVALID_INPUT)

    (asserts! 
      (is-eq 
        (mod verification-code u1000) 
        (mod computed-digest u1000)
      ) 
      ERR_PRINCIPAL_CLASH
    )

    (map-set authorization-matrix
      { record-key: record-key, accessor-principal: tx-sender }
      { access-granted: true }
    )

    (ok { 
      verification-successful: true, 
      digest-value: computed-digest, 
      verification-block: block-height 
    })
  )
)

;; Transfer custodianship
(define-public (reassign-custodian (record-key uint) (new-custodian-principal principal))
  (let
    (
      (record-content (unwrap! (map-get? provenance-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check record-key) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal record-content) tx-sender) ERR_ACCESS_FORBIDDEN)

    (map-set provenance-records
      { record-key: record-key }
      (merge record-content { custodian-principal: new-custodian-principal })
    )
    (ok true)
  )
)

;; Update record attributes
(define-public (modify-record-attributes 
  (record-key uint)
  (updated-designation (string-ascii 64))
  (updated-quantity uint)
  (updated-notes (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-record (unwrap! (map-get? provenance-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check record-key) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal current-record) tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (> (len updated-designation) u0) ERR_INVALID_INPUT)
    (asserts! (< (len updated-designation) u65) ERR_INVALID_INPUT)
    (asserts! (> updated-quantity u0) ERR_LIMIT_BREACH)
    (asserts! (< updated-quantity u1000000000) ERR_LIMIT_BREACH)
    (asserts! (> (len updated-notes) u0) ERR_INVALID_INPUT)
    (asserts! (< (len updated-notes) u129) ERR_INVALID_INPUT)
    (asserts! (validate-label-set updated-labels) ERR_METADATA_MALFORMED)

    (map-set provenance-records
      { record-key: record-key }
      (merge current-record { 
        asset-designation: updated-designation, 
        quantity-value: updated-quantity, 
        metadata-notes: updated-notes, 
        attribute-labels: updated-labels 
      })
    )
    (ok true)
  )
)

;; Establish tiered access control
(define-public (establish-tiered-authorization 
  (record-key uint)
  (authorized-principal principal)
  (block-duration uint)
  (authorization-tier uint)
)
  (let
    (
      (record-content (unwrap! (map-get? provenance-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
      (record-custodian (get custodian-principal record-content))
      (expiration-block (+ block-height block-duration))
    )
    (asserts! (record-exists-check record-key) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender record-custodian) 
      (is-eq tx-sender platform-owner)
    ) ERR_ACCESS_FORBIDDEN)

    (asserts! (> block-duration u0) ERR_INVALID_INPUT)
    (asserts! (<= block-duration u1440) ERR_INVALID_INPUT)
    (asserts! (and (>= authorization-tier u1) (<= authorization-tier u3)) ERR_INSUFFICIENT_RIGHTS)

    (asserts! (not (is-eq authorized-principal tx-sender)) ERR_PRINCIPAL_CLASH)

    (let
      (
        (tier-one-access (>= authorization-tier u1))
        (tier-two-access (>= authorization-tier u2))
        (tier-three-access (>= authorization-tier u3))
      )

      (if tier-three-access
        (asserts! (is-eq tx-sender platform-owner) ERR_ONLY_ADMIN_ACCESS)
        true
      )

      (map-set authorization-matrix
        { record-key: record-key, accessor-principal: authorized-principal }
        { access-granted: tier-one-access }
      )

      (let
        (
          (authorization-metadata {
            granted-by: tx-sender,
            granted-at-block: block-height,
            valid-until-block: expiration-block,
            tier-level: authorization-tier,
            record-quantity: (get quantity-value record-content)
          })
        )

        (let
          (
            (quantity-ceiling (if (is-eq authorization-tier u3) 
              u1000000000
              (if (is-eq authorization-tier u2)
                u100000
                u10000
              )
            ))
            (current-qty (get quantity-value record-content))
          )

          (asserts! (<= current-qty quantity-ceiling) ERR_LIMIT_BREACH)

          (asserts! (> expiration-block block-height) ERR_INVALID_INPUT)

          (let
            (
              (risk-assessment (+ 
                (* authorization-tier u10)
                (if (> block-duration u720) u50 u0)
                (if (> current-qty u50000) u30 u0)
              ))
            )

            (asserts! (< risk-assessment u150) ERR_INSUFFICIENT_RIGHTS)

            (ok { 
              authorization-successful: true,
              authorized-entity: authorized-principal,
              tier-level: authorization-tier,
              duration-blocks: block-duration,
              expires-at-block: expiration-block,
              risk-score: risk-assessment,
              issued-at-block: block-height,
              issued-by: tx-sender
            })
          )
        )
      )
    )
  )
)

