package tr.smartcity.banking;

import tr.smartcity.common.Receipt;

/**
 * What a caller learns about a payment: its id, its lifecycle state
 * (RESERVED, SENT, COMMITTED, RELEASED or PENDING_RECONCILE) and, once the
 * city has answered definitively, the city's signed receipt. The receipt is
 * null for utility payments (nothing is actuated) and while the outcome is
 * still unknown.
 */
public record PaymentResult(String paymentId, String state, Receipt receipt) {
    /** True once the payment can no longer change: COMMITTED or RELEASED. */
    public boolean isFinal() {
        return PaymentService.COMMITTED.equals(state) || PaymentService.RELEASED.equals(state);
    }
}
