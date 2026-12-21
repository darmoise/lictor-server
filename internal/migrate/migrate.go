// Package migrate verifies purchases made in other stores so they can be imported.
package migrate

import (
	"context"
	"errors"
)

// ErrNotVerified means the store does not confirm the purchase.
var ErrNotVerified = errors.New("purchase not verified")

// VerifiedPurchase is a confirmed purchase.
type VerifiedPurchase struct {
	ID         string
	ProductID  string // the store's own product code
	PurchaseID string // long random purchase id from the store (empty if the API gave none)
}

// ImportProvider checks a purchase reference against the store's API.
type ImportProvider interface {
	Verify(ctx context.Context, ref string) (VerifiedPurchase, error)
}
