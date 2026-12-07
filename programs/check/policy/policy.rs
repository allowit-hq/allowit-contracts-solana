use allowit::prelude::*;

/// Let my agent pay within a daily budget, and never more than my cap in one payment.
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    // "within a daily budget"
    allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT])?;
    allowit::daily_volume_limit(ctx, &ctx.params[allowit::DAILY_VOLUME_LIMIT])?;
    // "never more than my cap in one payment"
    let cap: i128 = ctx.params["payment_cap"].ok();
    if ctx.request.amount > cap {
        return Err(AllowitError::PaymentLimitExceeded);
    }
    Ok(())
}
