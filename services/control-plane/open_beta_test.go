package controlplane

import (
	"context"
	"testing"
	"time"
)

func TestOpenBetaTermsBaseNotPreviouslyDiscounted(t *testing.T) {
	for _, kind := range []string{"player", "club"} {
		p := Plan{ID: kind, Title: "Fixture", Kind: kind, PricePerSeatRub: 399, PeriodDays: 30, MaxSeats: 3, OpenBeta: true}
		seats := 3
		if kind == "club" {
			p.PricePerSeatRub = 299
			p.MaxSeats = 500
			seats = 500
		}
		for _, months := range []int{1, 3, 6, 12} {
			amount, term, err := p.QuotePayment(seats, months)
			want := p.PricePerSeatRub * int64(seats*months) * 50
			if err != nil || amount != want || term.Discount != 50 || term.Days != months*30 {
				t.Fatalf("%s/%d: %d %+v %v want %d", kind, months, amount, term, err, want)
			}
		}
		if _, _, err := p.QuotePayment(seats+1, 1); err == nil {
			t.Fatal("seat limit bypass")
		}
		p.OpenBeta = false
		amount, term, err := p.QuotePayment(1, 3)
		discount := 5
		if kind == "club" {
			discount = 0
		}
		if err != nil || term.Discount != discount || amount != p.PricePerSeatRub*3*int64(100-discount) {
			t.Fatal("policy OFF did not restore normal pricing")
		}
	}
}

func TestOpenBetaClubPreservesBenefitsAndFrozenOrders(t *testing.T) {
	s, a, sub, p, code := clubFixture(t)
	ctx := context.Background()
	p.OpenBeta = true
	p.PricingVersion = "beta-fixture"
	q, err := s.QuoteClubOrder(ctx, a, sub, p, 3, code, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if q.Amount != p.PricePerSeatRub*int64(sub.Seats)*3*50 || q.DiscountSource != "open_beta" || q.Entitlement || q.NewEntitlement || q.Referral || q.PromotionID != "" {
		t.Fatalf("beta consumed benefit: %+v", q)
	}
	key := "beta-fixture-unique-order-0001"
	order, err := s.ReserveClubOrder(ctx, a, sub, p, 3, code, &q.Amount, q.Version, key, "platega", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err = s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM promotion_reservations)+(SELECT count(*) FROM club_promotion_entitlements)+(SELECT count(*) FROM club_referral_credits WHERE reserved_payment_id IS NOT NULL)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("benefit mutated %d %v", n, err)
	}
	p.OpenBeta = false
	again, err := s.ReserveClubOrder(ctx, a, sub, p, 3, code, &q.Amount, q.Version, key, "platega", time.Now())
	if err != nil || !again.Existing || again.ID != order.ID || again.Quote.Amount != q.Amount {
		t.Fatalf("frozen order changed %+v %v", again, err)
	}
	// A beta purchase must not consume first-purchase eligibility after beta ends.
	if _, err = s.DB.Exec(ctx, `UPDATE payments SET status='succeeded' WHERE id=$1`, order.ID); err != nil {
		t.Fatal(err)
	}
	next, err := s.QuoteClubOrder(ctx, a, sub, p, 1, code, time.Now())
	if err != nil || !next.NewEntitlement || next.Discount != 30 {
		t.Fatalf("first-purchase benefit lost %+v %v", next, err)
	}
}

func TestOpenBetaPersonalBestSinglePromotion(t *testing.T) {
	s := codeStore(t)
	a, sub, p := promoAccount(t, s, "player", 0)
	id, code := campaign(t, s, "owner-test")
	p.OpenBeta = true
	q, err := s.QuotePromotion(context.Background(), a, sub, p, 1, code)
	if err != nil || q.Amount != 399 || q.Discount != 99 || q.DiscountSource != "promotion" || q.PromotionID != id {
		t.Fatalf("better single promo not selected %+v %v", q, err)
	}
	p.OpenBeta = false
	off, err := s.QuotePromotion(context.Background(), a, sub, p, 1, code)
	if err != nil || off.Amount != 399 || off.DiscountSource != "promotion" {
		t.Fatalf("OFF changed valid promotion %+v %v", off, err)
	}

}

func TestOpenBetaExistingClubBenefitAndReviewRemainIntact(t *testing.T) {
	s, a, sub, p, code := clubFixture(t)
	ctx := context.Background()
	old := reserveFixture(t, s, a, sub, p, 1, code, time.Now())
	if _, err := s.DB.Exec(ctx, `UPDATE payments SET status='succeeded' WHERE id=$1`, old.ID); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := s.DB.QueryRow(ctx, `SELECT row_to_json(e)::text FROM club_promotion_entitlements e WHERE account_id=$1`, a.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	p.OpenBeta = true
	reserveFixture(t, s, a, sub, p, 12, code, time.Now())
	var after string
	if err := s.DB.QueryRow(ctx, `SELECT row_to_json(e)::text FROM club_promotion_entitlements e WHERE account_id=$1`, a.ID).Scan(&after); err != nil || before != after {
		t.Fatalf("existing benefit changed %v", err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE club_promotion_entitlements SET review_required=true WHERE account_id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QuoteClubOrder(ctx, a, sub, p, 1, "", time.Now()); err == nil || err.Error() != "PROMO_REVIEW_REQUIRED" {
		t.Fatalf("review bypass %v", err)
	}
}

func TestOpenBetaPersonalFrozenOrdinaryOrder(t *testing.T) {
	s := codeStore(t)
	a, sub, p := promoAccount(t, s, "player", 0)
	p.OpenBeta = true
	ctx := context.Background()
	amount := int64(19950)
	order, err := s.ReservePersonalOrder(ctx, a, sub.ID, p, 1, &amount, "beta-personal-fixture-00001", "platega")
	if err != nil || order.Quote.Amount != amount || order.Quote.DiscountSource != "open_beta" {
		t.Fatalf("beta personal %+v %v", order, err)
	}
	p.OpenBeta = false
	again, err := s.ReservePersonalOrder(ctx, a, sub.ID, p, 1, &amount, "beta-personal-fixture-00001", "platega")
	if err != nil || !again.Existing || again.ID != order.ID || again.Quote.Amount != amount {
		t.Fatalf("personal repriced %+v %v", again, err)
	}
}
