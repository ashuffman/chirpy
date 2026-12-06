-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (
    token, 
    created_at, 
    updated_at, 
    user_id, 
    expires_at 
    )
VALUES (
    $1,
    NOW(),
    NOW(),
    $2,
    NOW() + INTERVAL '60 days'
)
RETURNING *;

-- name: LookUpRefreshToken :one
SELECT *
FROM refresh_tokens
WHERE 
    token = $1;

-- name: GetUserFromRefreshToken :one
SELECT users.*
FROM refresh_tokens 
    JOIN users ON refresh_tokens.user_id = users.id;

-- name: RevokeRefreshToken :exec
UPDATE refresh_tokens
SET
    revoked_at = NOW(),
    updated_at = NOW()
WHERE token = $1;