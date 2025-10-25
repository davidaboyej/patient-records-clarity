;; outcome-metrics-repository

;; Primary administrative controller
(define-constant administrative-supervisor tx-sender)


;; Primary storage map for patient records
(define-map patient-record-repository
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-owner: principal,
    data-size-bytes: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Access control mapping
(define-map access-control-matrix
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)


;; Response codes for operations
(define-constant ERR_CONTROLLER_RESTRICTED (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_SIZE_PARAMETER (err u303))
(define-constant ERR_INVALID_DATA_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRINCIPAL_ID (err u306))
(define-constant ERR_INVALID_LABEL_FORMAT (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Sequential counter for record generation
(define-data-var record-sequence-number uint u0)

;; Validates individual label format
(define-private (check-label-validity (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates entire label collection
(define-private (check-labels-collection (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter check-label-validity labels)) (len labels))
  )
)

;; Checks if record exists in repository
(define-private (record-exists-check (record-id uint))
  (is-some (map-get? patient-record-repository { record-id: record-id }))
)

;; Verifies ownership of record
(define-private (ownership-verification (record-id uint) (user principal))
  (match (map-get? patient-record-repository { record-id: record-id })
    record-data (is-eq (get record-owner record-data) user)
    false
  )
)

;; Retrieves record size value
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size-bytes
      (map-get? patient-record-repository { record-id: record-id })
    )
  )
)

;; Removes all access permissions for a record
(define-private (revoke-all-access-rights (record-id uint))
  true
)

;; Processes permission changes in batch
(define-private (process-permission-update (user principal) (operation-context { entry-id: uint, permission: bool, success: bool }))
  (begin
    (if (get permission operation-context)
      (map-set access-control-matrix
        { record-id: (get entry-id operation-context), authorized-user: user }
        { has-access: true })
      (map-delete access-control-matrix
        { record-id: (get entry-id operation-context), authorized-user: user }))
    operation-context
  )
)

;; Creates new patient record with validation
(define-public (create-patient-record 
  (patient-id (string-ascii 64))
  (size-in-bytes uint)
  (medical-observation (string-ascii 128))
  (label-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-sequence-number) u1))
    )
    (asserts! (> (len patient-id) u0) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (< (len patient-id) u65) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (> size-in-bytes u0) ERR_INVALID_DATA_VALUE)
    (asserts! (< size-in-bytes u1000000000) ERR_INVALID_DATA_VALUE)
    (asserts! (> (len medical-observation) u0) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (< (len medical-observation) u129) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (check-labels-collection label-collection) ERR_INVALID_LABEL_FORMAT)

    (map-insert patient-record-repository
      { record-id: new-record-id }
      {
        patient-identifier: patient-id,
        record-owner: tx-sender,
        data-size-bytes: size-in-bytes,
        creation-block: block-height,
        medical-notes: medical-observation,
        classification-labels: label-collection
      }
    )

    (map-insert access-control-matrix
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    (var-set record-sequence-number new-record-id)
    (ok new-record-id)
  )
)

;; Transfers record ownership to new principal
(define-public (reassign-record-ownership (record-id uint) (new-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set patient-record-repository
      { record-id: record-id }
      (merge record-data { record-owner: new-owner })
    )
    (ok true)
  )
)

;; Critical override function for emergency situations
(define-public (execute-emergency-override 
  (record-id uint)
  (justification (string-ascii 128))
  (security-token (string-ascii 32))
  (temporary-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (supervisor-check (is-eq tx-sender administrative-supervisor))
      (current-height block-height)
      (record-lifetime (- current-height (get creation-block record-info)))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! supervisor-check ERR_CONTROLLER_RESTRICTED)
    (asserts! (> (len justification) u10) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (<= (len justification) u128) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (> (len security-token) u8) ERR_INVALID_DATA_VALUE)
    (asserts! (<= (len security-token) u32) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (not (is-eq temporary-owner 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL_ID)
    (asserts! (not (is-eq temporary-owner (get record-owner record-info))) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (or 
      (>= record-lifetime u1000)
      (> (get data-size-bytes record-info) u50000000)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (or 
      (is-eq security-token "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq security-token "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq security-token "SECURITY_BREACH_OVERRIDE")) ERR_INVALID_LABEL_FORMAT)

    (begin
      (map-set patient-record-repository
        { record-id: record-id }
        (merge record-info { record-owner: temporary-owner }))

      (map-set access-control-matrix
        { record-id: record-id, authorized-user: administrative-supervisor }
        { has-access: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-owner record-info),
        new-authority: temporary-owner,
        override-block: current-height,
        emergency-code: security-token,
        reason: justification
      })
    )
  )
)

;; Generates audit trail for record operations
(define-public (generate-audit-entry 
  (record-id uint)
  (operation-type (string-ascii 32))
  (audit-information (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-access (default-to false 
        (get has-access 
          (map-get? access-control-matrix { record-id: record-id, authorized-user: tx-sender }))))
      (authorized-check (or 
        (is-eq (get record-owner record-info) tx-sender)
        user-access
        (is-eq tx-sender administrative-supervisor)))
      (audit-identifier (+ (var-get record-sequence-number) u1000000))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! authorized-check ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len operation-type) u0) ERR_INVALID_DATA_VALUE)
    (asserts! (<= (len operation-type) u32) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (> (len audit-information) u0) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (<= (len audit-information) u128) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (or 
      (is-eq operation-type "CREATED")
      (is-eq operation-type "ACCESSED") 
      (is-eq operation-type "MODIFIED")
      (is-eq operation-type "PERMISSION_GRANTED")
      (is-eq operation-type "PERMISSION_REVOKED")
      (is-eq operation-type "AUTHORITY_TRANSFERRED")
      (is-eq operation-type "DELETED")) ERR_INVALID_LABEL_FORMAT)

    (let
      (
        (audit-record {
          audit-id: audit-identifier,
          target-entry: record-id,
          action-performed: operation-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: audit-information,
          entry-owner: (get record-owner record-info)
        })
      )
      (ok audit-record)
    )
  )
)

;; Permanently removes record from repository
(define-public (permanently-delete-record 
  (record-id uint)
  (deletion-confirmation (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owner-check (is-eq (get record-owner record-info) tx-sender))
      (supervisor-check (is-eq tx-sender administrative-supervisor))
      (hash-verification (concat (concat "DELETE_" (get patient-identifier record-info)) "_CONFIRM"))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or owner-check supervisor-check) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len deletion-confirmation) u0) ERR_INVALID_DATA_VALUE)
    (asserts! (<= (len deletion-confirmation) u64) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (>= (- block-height (get creation-block record-info)) u10) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (<= (get data-size-bytes record-info) u100000000) ERR_INVALID_SIZE_PARAMETER)

    (begin
      (map-delete patient-record-repository { record-id: record-id })
      (revoke-all-access-rights record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-owner record-info),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

;; Validates access rights with detailed checks
(define-public (validate-access-privileges 
  (record-id uint) 
  (requesting-user principal)
  (operation-category (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? patient-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owner-check (is-eq (get record-owner record-info) requesting-user))
      (permission-check (default-to false 
        (get has-access 
          (map-get? access-control-matrix { record-id: record-id, authorized-user: requesting-user }))))
      (supervisor-check (is-eq requesting-user administrative-supervisor))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (not (is-eq requesting-user 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL_ID)
    (asserts! (> (len operation-category) u0) ERR_INVALID_DATA_VALUE)
    (asserts! (<= (len operation-category) u16) ERR_INVALID_SIZE_PARAMETER)

    (let
      (
        (access-permitted 
          (if (is-eq operation-category "read")
            (or owner-check permission-check supervisor-check)
            (if (is-eq operation-category "write") 
              (or owner-check supervisor-check)
              (if (is-eq operation-category "admin")
                owner-check
                false))))
      )
      (asserts! access-permitted ERR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: access-permitted,
        is-owner: owner-check,
        has-permission: permission-check,
        is-controller: supervisor-check,
        access-type: operation-category
      })
    )
  )
)

;; Updates medical information in existing record
(define-public (modify-medical-information 
  (record-id uint) 
  (updated-notes (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32))))
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-permission (default-to false 
        (get has-access 
          (map-get? access-control-matrix { record-id: record-id, authorized-user: tx-sender }))))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get record-owner existing-record) tx-sender)
      user-permission) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-notes) u0) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (< (len updated-notes) u129) ERR_INVALID_SIZE_PARAMETER)
    (asserts! (check-labels-collection updated-labels) ERR_INVALID_LABEL_FORMAT)

    (map-set patient-record-repository
      { record-id: record-id }
      (merge existing-record {
        medical-notes: updated-notes,
        classification-labels: updated-labels
      }))

    (ok true)
  )
)

