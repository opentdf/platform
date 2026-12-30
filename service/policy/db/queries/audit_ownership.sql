-- name: lockAuditNamespace :one
SELECT name FROM attribute_namespaces WHERE id = $1 FOR SHARE;

-- name: lockAuditNamespaceForDelete :one
SELECT name FROM attribute_namespaces WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditDefinition :one
SELECT namespace_id, name FROM attribute_definitions WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditValue :one
SELECT attribute_definition_id, value FROM attribute_values WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditSubjectMapping :one
SELECT namespace_id, attribute_value_id FROM subject_mappings WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditResourceMapping :one
SELECT namespace_id, attribute_value_id FROM resource_mappings WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditTrigger :one
SELECT attribute_value_id FROM obligation_triggers WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditDynamicValueMapping :one
SELECT namespace_id FROM dynamic_value_mappings WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditAction :one
SELECT namespace_id FROM actions WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditResourceGroup :one
SELECT namespace_id FROM resource_mapping_groups WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditRegisteredResource :one
SELECT namespace_id FROM registered_resources WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditRegisteredValue :one
SELECT registered_resource_id FROM registered_resource_values WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockAuditConditionSet :one
SELECT namespace_id FROM subject_condition_set WHERE id = $1 FOR NO KEY UPDATE;

-- name: lockUnmappedConditionSetsForAudit :many
SELECT id, namespace_id
FROM subject_condition_set
WHERE id NOT IN (SELECT DISTINCT sm.subject_condition_set_id FROM subject_mappings sm)
ORDER BY id
FOR UPDATE;

-- name: deleteAuditedUnmappedConditionSets :many
DELETE FROM subject_condition_set
WHERE id = ANY(sqlc.arg(ids)::uuid[])
  AND id NOT IN (SELECT DISTINCT sm.subject_condition_set_id FROM subject_mappings sm)
RETURNING id;
