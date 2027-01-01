package store

import (
	"context"
	"fmt"

	relay "github.com/c6svault/relay"
)

// appendActivity adds an event to the organization's hash chain inside the caller's transaction.
func appendActivity(ctx context.Context, transaction *tx, organizationID string, value relay.Activity) error {
	// The no-op update locks an existing head without a failed insert.
	if _, err := transaction.Exec(ctx, `INSERT INTO activity_chain_heads (organization_id,sequence,head_hash,updated_at)
		VALUES ($1,0,$2,SYSDATE(6)) ON DUPLICATE KEY UPDATE sequence=sequence`, organizationID, make([]byte, 32)); err != nil {
		return fmt.Errorf("initialize activity chain: %w", err)
	}
	var sequence int64
	var previousHash []byte
	if err := transaction.QueryRow(ctx, `SELECT sequence,head_hash FROM activity_chain_heads WHERE organization_id=$1 FOR UPDATE`,
		organizationID).Scan(&sequence, &previousHash); err != nil {
		return fmt.Errorf("lock activity chain: %w", err)
	}
	eventID, err := relay.NewIdentifier("evt_")
	if err != nil {
		return err
	}
	occurredAt, err := databaseClock(ctx, transaction)
	if err != nil {
		return err
	}
	sequence++
	eventHash := relay.ActivityHash(organizationID, eventID, sequence, value, occurredAt, previousHash)
	if _, err := transaction.Exec(ctx, `INSERT INTO activity_events (
			id,organization_id,sequence,event_type,result,actor_device_id,source_device_id,
			approver_device_id,request_id,item_id,field_id,revision,occurred_at,previous_hash,event_hash
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, eventID, organizationID, sequence, value.Type, value.Result,
		value.ActorDeviceID, value.SourceDeviceID, value.ApproverDeviceID, value.RequestID, value.ItemID,
		value.FieldID, value.Revision, occurredAt, previousHash, eventHash[:]); err != nil {
		return fmt.Errorf("append activity event: %w", err)
	}
	if _, err := transaction.Exec(ctx, `UPDATE activity_chain_heads SET sequence=$2,head_hash=$3,updated_at=$4 WHERE organization_id=$1`,
		organizationID, sequence, eventHash[:], occurredAt); err != nil {
		return fmt.Errorf("advance activity chain: %w", err)
	}
	return nil
}
