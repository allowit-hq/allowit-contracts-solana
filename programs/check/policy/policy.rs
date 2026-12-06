use allowit::prelude::*;

/// Let my agent pay within a daily budget, never more than my cap in one payment, and at most
/// so many payments in one day.
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    // "within a daily budget"
    allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT])?;
    allowit::daily_volume_limit(ctx, &ctx.params[allowit::DAILY_VOLUME_LIMIT])?;
    // "never more than my cap in one payment"
    let cap: i128 = ctx.params["payment_cap"].ok();
    if ctx.request.amount > cap {
        return Err(AllowitError::PaymentLimitExceeded);
    }
    // "and at most so many payments in one day"
    let count: i128 = allowit::get_state(ctx, "day_count")?.unwrap_or(0);
    let most: i128 = ctx.params["day_payments"].ok();
    if count >= most {
        return Err(AllowitError::CallLimitExceeded);
    }
    allowit::set_state(ctx, "day_count", count + 1)?;
    // The largest payment so far, for the owner to read.
    let largest: i128 = allowit::get_state(ctx, "largest")?.unwrap_or(0);
    if ctx.request.amount > largest {
        allowit::set_state(ctx, "largest", ctx.request.amount)?;
    }
    Ok(())
}
