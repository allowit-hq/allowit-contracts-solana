use allowit::prelude::*;
/// Let my agent pay the data vendor EcatBj5LfwjPc81vpZCAQNyjN8221MSwajEj73PQMLhy at most 1 USDC per payment and 5 USDC per day, only to that vendor. When a payment is above 0.5 USDC, ask me first.
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    // "pay"
    allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    // "USDC"
    allowit::tokens(ctx, &ctx.params[allowit::TOKENS])?;
    // "per payment"
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    // "per day"
    allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT])?;
    // "only to that vendor"
    allowit::destinations(ctx, &ctx.params[allowit::DESTINATIONS])?;
    let threshold: i128 = allowit::param(ctx, "approval_threshold");
    if ctx.request.amount > threshold {
        // "When a payment is above 0.5 USDC, ask me first."
        allowit::decision(ctx, &allowit::AllowitDecision {
            id: "user_approval",
            query: "Is this payment approved by the owner?",
            deny_below: 10000,
            allow_above: 10000,
        })?;
    }
    Ok(())
}
