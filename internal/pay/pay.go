// Package pay defines the payment provider abstraction.
package pay

import "context"

// CreateRequest describes a payment to create.
type CreateRequest struct {
	IdempotenceKey string
	Email          string
	Product        string
	Description    string
	Amount         string // "100.00"
	Currency       string
	ReturnURL      string
	FlowID         string
	AppID          string
}

// Created is the result of creating a payment.
type Created struct {
	ID              string
	ConfirmationURL string
}

// Payment is the provider's view of a payment.
type Payment struct {
	ID       string
	Status   string
	Paid     bool
	Amount   string
	Currency string
	Metadata map[string]string
}

// PaymentProvider creates payments and re-fetches them for verification.
type PaymentProvider interface {
	CreatePayment(ctx context.Context, r CreateRequest) (Created, error)
	GetPayment(ctx context.Context, id string) (Payment, error)
}
