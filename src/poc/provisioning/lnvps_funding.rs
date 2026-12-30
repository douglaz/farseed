//! LNVPS's initial invoice workflow and its legacy journal evidence.
use super::*;

impl<S: Storage> Store<S> {
    pub(super) async fn initial_funding(
        &mut self,
        api: &mut impl Api,
        p: Purchase,
        issue_invoice: bool,
    ) -> Result<protocol::FundingStatus, String> {
        if !p.vendor.uses_balance() {
            return self.lnvps_initial_funding(api, p, issue_invoice).await;
        }
        let vm = p.vm.as_ref().ok_or(REFUSED)?;
        let machine = match p.vendor.balance_evidence(vm) {
            Some(machine) => machine,
            None => {
                let id = p.vendor.id(vm)?;
                let updated = self.provider_read(api, p.vendor.get(&id)).await?;
                let Some(machine) = p.vendor.balance_evidence(&updated) else {
                    return Ok(protocol::FundingStatus::Pending);
                };
                if machine != id || !p.vendor.same_vm_identity(vm, &updated) {
                    return Err(REFUSED.into());
                }
                self.procurement_commit(Record::Observation(updated))
                    .await?;
                machine
            }
        };
        Ok(protocol::FundingStatus::Confirmed(
            protocol::FundingEvidence::Balance {
                machine,
                observed_at: api.now(),
            },
        ))
    }

    async fn lnvps_initial_funding(
        &mut self,
        api: &mut impl Api,
        mut p: Purchase,
        issue_invoice: bool,
    ) -> Result<protocol::FundingStatus, String> {
        if p.payment.is_none() {
            if self.associate_payment(api, issue_invoice).await? {
                return Ok(protocol::FundingStatus::Pending);
            }
            p = self.procurement.clone().ok_or(REFUSED)?;
        }
        let payment = p.payment.as_ref().ok_or(REFUSED)?;
        let updated = self
            .provider_read(api, p.vendor.payment(p.vendor.payment_id(payment)?))
            .await?;
        let Record::Payment { payment, paid_at } = self.payment_record(updated.clone(), api.now())
        else {
            unreachable!();
        };
        if let Some(paid_at) = paid_at {
            Ok(protocol::FundingStatus::Confirmed(
                protocol::FundingEvidence::Invoice { payment, paid_at },
            ))
        } else {
            self.procurement_commit(Record::Payment { payment, paid_at })
                .await?;
            let expired = match saved_invoice_deadline(p.vendor, &updated) {
                Some(ns) => api.now_millis() >= ns.div_ceil(NANOS_PER_MILLI),
                None if p.invoice_recovery.is_some() => return Err(REFUSED.into()),
                None => p.vendor.payment_expires(&updated)? <= api.now(),
            };
            if expired {
                if p.invoice_recovery.is_some() {
                    return Err(
                        "This invoice has expired. Press “Check now” if you already paid.".into(),
                    );
                }
                return Err("Initial invoice expired; this purchase remains paused with the same VM/payment. Reissue is unsupported.".into());
            }
            Err(
                "Waiting for external payment of the displayed initial invoice; Refresh later."
                    .into(),
            )
        }
    }

    async fn initial_billing_quote(&mut self, api: &mut impl Api) -> Result<Billing, String> {
        let p = self.procurement.clone().ok_or(REFUSED)?;
        let vm_id = p.vendor.id(p.vm.as_ref().ok_or(REFUSED)?)?;
        // The quote is for this same approved machine, not an unverified current configuration.
        let vm = self
            .provider_read(api, self.procurement_vendor().get(&vm_id))
            .await?;
        self.procurement_commit(Record::Observation(vm)).await?;
        let value = self
            .provider_read(api, p.vendor.invoice_quote(&vm_id))
            .await?;
        Ok(Billing {
            vm_id,
            terms: p.vendor.parse_billing(&value)?,
        })
    }
    /// Returns true when recovery already checked the selected unpaid invoice by ID.
    pub(super) async fn associate_payment(
        &mut self,
        api: &mut impl Api,
        issue: bool,
    ) -> Result<bool, String> {
        let p = self.procurement.clone().ok_or(REFUSED)?;
        if let Some(block) = p.invoice_recovery_block {
            return Err(block.message().into());
        }
        let vm = p.vm.as_ref().ok_or(REFUSED)?;
        let vm_id = p.vendor.id(vm)?;
        self.procurement_recovery.stop = None;
        let checked_at = api.now();
        let value = self
            .provider_read(api, p.vendor.invoice_history(&vm_id))
            .await?;
        let history_received_at_ms = api.now_millis();
        let history_status = api.response_status();
        if !(200..300).contains(&history_status) {
            return Err(REFUSED.into());
        }
        self.check_invoice_recovery_history(&vm_id, &value, history_received_at_ms)
            .await?;
        let history = p
            .vendor
            .initial_history(&value)
            .map_err(|_| INVOICE_HISTORY_INCOMPLETE)?;
        if !history.is_empty() {
            if p.invoice.is_none() && history.len() != 1 {
                return Err("The provider shows more than one invoice for this machine. This purchase is paused.".into());
            }
            if p.billing.is_none() {
                let billing = self.initial_billing_quote(api).await?;
                self.procurement_commit(Record::BillingQuoted(billing))
                    .await?;
            }
            let saved = self.procurement.as_ref().ok_or(REFUSED)?;
            if p.invoice.is_some() {
                let present = history
                    .iter()
                    .map(|row| p.vendor.canonical_payment_id(row))
                    .collect::<Result<BTreeSet<_>, String>>()?;
                if saved.invoice_history_ids.iter().any(|id| {
                    !present.contains(id)
                        && !saved
                            .invoice_recovery
                            .as_ref()
                            .is_some_and(|recovery| recovery.observed_ids.contains(id))
                }) {
                    return Err(INVOICE_TERMS_UNVERIFIED.into());
                }
            }
            if !failing_payments(saved, &history)?.is_empty() {
                self.offer_payment_stop(history, history_status, checked_at)?;
                return Err(INVOICE_TERMS_UNVERIFIED.into());
            }
            let observed_at_ms =
                history_received_at_ms.max(saved.invoice_history_at_ms.unwrap_or_default());
            let now = api.now().max(observed_at_ms / 1_000);
            if let [payment] = history.as_slice()
                && p.invoice_recovery.is_none()
            {
                if p.invoice.is_some() && p.vendor.payment_expires(payment)? <= now {
                    return Err(INVOICES_EXPIRED.into());
                }
                // An invoice past only its signed deadline is saved: the page offers no payment,
                // but its identity keeps the payment check and blocks another issuance.
                check_unpaid_invoice_arrival(saved, payment)?;
                self.procurement_commit(self.payment_record(payment.clone(), now))
                    .await?;
                return Ok(false);
            }
            let terms = &p.billing.as_ref().ok_or(REFUSED)?.terms;
            let approved_max = approved_wallet_max(terms);
            let previous = p.invoice_recovery.as_ref();
            let mut observed_ids = previous.map(|r| r.observed_ids.clone()).unwrap_or_default();
            let mut expired_ids = BTreeSet::new();
            let mut wallet_amount = previous.map(|r| r.wallet_amount_millisats);
            let mut ranked = Vec::new();
            let now_millis = api.now_millis().max(observed_at_ms);
            for row in &history {
                let lightning = p
                    .vendor
                    .new_invoice_terms(row, approved_max)
                    .ok_or(INVOICE_TERMS_UNVERIFIED)?;
                if wallet_amount.is_some_and(|amount| amount != lightning.amount_millisats) {
                    return Err(INVOICE_TERMS_UNVERIFIED.into());
                }
                wallet_amount = Some(lightning.amount_millisats);
                let expires = payment_deadline(p.vendor, row, lightning.expires)?;
                let payment_id = p.vendor.canonical_payment_id(row)?;
                observed_ids.insert(payment_id.clone());
                if now_millis >= expires.div_ceil(NANOS_PER_MILLI) {
                    expired_ids.insert(payment_id);
                    continue;
                }
                if previous.is_some_and(|r| r.expired_unshown_ids.contains(&payment_id)) {
                    continue;
                }
                ranked.push((
                    (p.vendor.payment_times(row)?.created_ns, payment_id),
                    row,
                    expires,
                ));
            }
            if observed_ids.len() >= PAYMENT_HISTORY_LIMIT {
                return self
                    .block_invoice_recovery(InvoiceRecoveryBlock::HistoryLimit)
                    .await;
            }
            let wallet_amount_millisats = wallet_amount.ok_or(REFUSED)?;
            ranked.sort_by(|left, right| left.0.cmp(&right.0));
            let remember_expired = |expired_ids: &mut BTreeSet<String>, checked_at_ms: u64| {
                expired_ids.extend(
                    ranked
                        .iter()
                        .filter(|(_, _, deadline)| {
                            checked_at_ms >= deadline.div_ceil(NANOS_PER_MILLI)
                        })
                        .map(|((_, id), _, _)| id.clone()),
                );
            };
            self.remember_invoice_recovery(
                api,
                &observed_ids,
                &mut expired_ids,
                wallet_amount_millisats,
                &remember_expired,
            )
            .await?;
            let Some(((_, selected_id), payment, expires)) = ranked
                .iter()
                .find(|((_, id), _, _)| !expired_ids.contains(id))
            else {
                return Err(INVOICES_EXPIRED.into());
            };
            let created = p.vendor.created(vm)?;
            let request = p.vendor.payment(p.vendor.payment_id(payment)?);
            let detail = self.provider_read(api, request).await;
            let detail_checked_at_ms = api.now_millis();
            let detail_ok = (200..300).contains(&api.response_status());
            if detail_ok
                && detail.as_ref().is_ok_and(|value| {
                    p.vendor.paid(value)
                        && p.vendor.is_machine_payment(value, &vm_id)
                        && p.vendor
                            .payment_id(value)
                            .is_ok_and(|id| id.eq_ignore_ascii_case(selected_id))
                })
            {
                return self
                    .block_invoice_recovery(InvoiceRecoveryBlock::AlreadyPaid)
                    .await;
            }
            remember_expired(&mut expired_ids, detail_checked_at_ms);
            self.remember_invoice_recovery(
                api,
                &observed_ids,
                &mut expired_ids,
                wallet_amount_millisats,
                &remember_expired,
            )
            .await?;
            let detail = detail.map_err(|_| INVOICE_DETAIL_UNVERIFIED)?;
            if !detail_ok
                || !p.vendor.suitable_payment(&detail, &vm_id, terms, created)
                || recovered_payment_changed(p.vendor, payment, &detail)?
            {
                return Err(INVOICE_DETAIL_UNVERIFIED.into());
            }
            // A sibling can settle while the selected invoice is being checked.
            let latest = self
                .provider_read(api, p.vendor.invoice_history(&vm_id))
                .await;
            let latest_received_at_ms = api.now_millis();
            let history_ok = (200..300).contains(&api.response_status());
            if history_ok && let Ok(value) = &latest {
                self.check_invoice_recovery_history(&vm_id, value, latest_received_at_ms)
                    .await?;
            }
            remember_expired(
                &mut expired_ids,
                latest_received_at_ms.max(detail_checked_at_ms),
            );
            self.remember_invoice_recovery(
                api,
                &observed_ids,
                &mut expired_ids,
                wallet_amount_millisats,
                &remember_expired,
            )
            .await?;
            let latest = latest.map_err(|_| INVOICE_TERMS_UNVERIFIED)?;
            let latest = p
                .vendor
                .initial_history(&latest)
                .map_err(|_| INVOICE_TERMS_UNVERIFIED)?;
            if !history_ok || latest.len() != history.len() {
                return Err(INVOICE_TERMS_UNVERIFIED.into());
            }
            let earlier = history
                .iter()
                .map(|row| Ok((p.vendor.canonical_payment_id(row)?, row)))
                .collect::<Result<BTreeMap<_, _>, String>>()?;
            for row in &latest {
                let id = p.vendor.canonical_payment_id(row)?;
                let previous = earlier.get(&id).ok_or(INVOICE_TERMS_UNVERIFIED)?;
                if !p.vendor.suitable_payment(row, &vm_id, terms, created)
                    || recovered_payment_changed(p.vendor, previous, row)?
                {
                    return Err(INVOICE_TERMS_UNVERIFIED.into());
                }
            }
            remember_expired(&mut expired_ids, api.now_millis().max(detail_checked_at_ms));
            if expired_ids.contains(selected_id) {
                self.remember_invoice_recovery(
                    api,
                    &observed_ids,
                    &mut expired_ids,
                    wallet_amount_millisats,
                    &remember_expired,
                )
                .await?;
                return Err(INVOICE_EXPIRED_BEFORE_DISPLAY.into());
            }
            let record = Record::RecoveredPayment {
                payment: detail,
                observed_ids: observed_ids.clone(),
                expired_ids: expired_ids.clone(),
            };
            self.procurement_ready()?;
            let mut next = self.procurement_projection(&record)?;
            let number = self.commit(&Event::Procurement(record.clone())).await?;
            // This action still owns the store lock. No report has carried the selected
            // invoice. Keep it out of the view even if the second append fails.
            let checked_at_ms = api.now_millis();
            if checked_at_ms >= expires.div_ceil(NANOS_PER_MILLI) {
                remember_expired(&mut expired_ids, checked_at_ms);
                let result = async {
                    expire_unshown_recovered_payment(&mut next, checked_at_ms, &expired_ids)?;
                    let expired = Record::RecoveredPaymentExpiredBeforeDisplay {
                        checked_at_ms,
                        expired_ids: expired_ids.clone(),
                    };
                    let number = self.commit(&Event::Procurement(expired.clone())).await?;
                    self.apply_procurement(number, &expired, next, ProcurementApply::Live)
                }
                .await;
                if let Err(why) = result {
                    self.failed = Some(why);
                    return Err(INVOICE_REOPEN_TO_CHECK.into());
                }
                self.remember_invoice_recovery(
                    api,
                    &observed_ids,
                    &mut expired_ids,
                    wallet_amount_millisats,
                    &remember_expired,
                )
                .await?;
                return Err(INVOICE_EXPIRED_BEFORE_DISPLAY.into());
            }
            self.apply_procurement(number, &record, next, ProcurementApply::Live)?;
            return Ok(true);
        }
        if p.invoice_recovery.is_some() {
            return Err(INVOICE_TERMS_UNVERIFIED.into());
        }
        if p.invoice.is_some() {
            return Err(INVOICE_CONFIRMATION_MISSING.into());
        }
        if p.vendor.is_lnvps() && self.provider_account_entered() {
            return Err(ENTERED_ISSUANCE_REFUSED.into());
        }
        let fresh = self.initial_billing_quote(api).await?;
        if p.billing.as_ref() != Some(&fresh) {
            self.procurement_commit(Record::BillingQuoted(fresh))
                .await?;
            return Err("Review the current initial Lightning quote and explicitly approve issuance for the first approved billing period.".into());
        }
        if !issue {
            return Err("Approve issuance of the initial Lightning invoice for the first approved billing period.".into());
        }
        let current = self
            .procurement
            .as_ref()
            .and_then(|p| p.vm.as_ref())
            .ok_or(REFUSED)?;
        if p.vendor.has_billing_evidence(current) {
            return Err("Existing billing evidence prevents initial invoice issuance.".into());
        }
        self.procurement_commit(Record::InvoiceSent(Invoice {
            before: Vec::new(),
            started: api.now(),
        }))
        .await?;
        let payment = self
            .provider_read(api, p.vendor.invoice(&vm_id))
            .await
            .map_err(|_| INVOICE_CONFIRMATION_MISSING)?;
        check_unpaid_invoice_arrival(&p, &payment)?;
        self.procurement_commit(self.payment_record(payment, api.now()))
            .await?;
        Ok(false)
    }

    pub(super) async fn check_invoice_recovery_history(
        &mut self,
        vm_id: &ProviderId,
        value: &Value,
        received_at_ms: u64,
    ) -> Result<(), String> {
        let p = self.procurement.as_ref().ok_or(REFUSED)?;
        if !invoice_history_pending(p) {
            return Ok(());
        }
        if let Some(block) = p.invoice_recovery_block {
            return Err(block.message().into());
        }
        let Some(inventory) = p.vendor.payment_inventory(value, vm_id) else {
            return Ok(());
        };
        if inventory.paid_for_machine {
            return self
                .block_invoice_recovery(InvoiceRecoveryBlock::AlreadyPaid)
                .await;
        }
        if inventory.truncated {
            return self
                .block_invoice_recovery(InvoiceRecoveryBlock::HistoryLimit)
                .await;
        }
        let known = known_invoice_ids(p)?;
        let new_ids = inventory
            .ids
            .difference(&known)
            .cloned()
            .collect::<BTreeSet<_>>();
        if known.len() + new_ids.len() >= PAYMENT_HISTORY_LIMIT {
            return self
                .block_invoice_recovery(InvoiceRecoveryBlock::HistoryLimit)
                .await;
        }
        if !new_ids.is_empty()
            || p.invoice_history_at_ms
                .is_none_or(|saved| received_at_ms > saved)
        {
            self.record_invoice_recovery(Record::InvoiceHistoryObserved {
                ids: new_ids,
                received_at_ms,
            })
            .await?;
        }
        Ok(())
    }

    async fn remember_invoice_recovery(
        &mut self,
        api: &impl Api,
        observed_ids: &BTreeSet<String>,
        expired_ids: &mut BTreeSet<String>,
        wallet_amount_millisats: u64,
        remember_expired: impl Fn(&mut BTreeSet<String>, u64),
    ) -> Result<(), String> {
        loop {
            remember_expired(expired_ids, api.now_millis());
            if self
                .procurement
                .as_ref()
                .and_then(|p| p.invoice_recovery.as_ref())
                .is_some_and(|saved| {
                    saved.observed_ids == *observed_ids
                        && expired_ids.is_subset(&saved.expired_unshown_ids)
                })
            {
                return Ok(());
            }
            // After the first record, each iteration must add a newly expired ID
            // from the bounded, verified history. No provider read happens here.
            self.record_invoice_recovery(Record::InvoiceRecoveryObserved {
                observed_ids: observed_ids.clone(),
                expired_ids: expired_ids.clone(),
                wallet_amount_millisats,
            })
            .await?;
        }
    }

    async fn block_invoice_recovery<T>(
        &mut self,
        block: InvoiceRecoveryBlock,
    ) -> Result<T, String> {
        self.record_invoice_recovery(Record::InvoiceRecoveryBlocked(block))
            .await?;
        Err(block.message().into())
    }

    async fn record_invoice_recovery(&mut self, record: Record) -> Result<(), String> {
        if let Err(why) = self.procurement_commit(record).await {
            self.failed = Some(why);
            return Err(INVOICE_REOPEN_TO_CHECK.into());
        }
        Ok(())
    }
    /// Explicit bounded progress. Refresh never sends a create or invoice whose intent exists.
    /// Automatic observation can only read the saved payment, never issue an invoice.
    pub(crate) async fn procurement_payment_check(
        &mut self,
        api: &mut impl Api,
    ) -> Result<(), String> {
        self.check_api(api)?;
        let purchase = self.procurement.as_ref().ok_or(REFUSED)?;
        if purchase.target.is_some() || purchase.balance_funding.is_some() {
            return Ok(());
        }
        if let Some(block) = purchase.invoice_recovery_block {
            return Err(block.message().into());
        }
        let payment = purchase
            .payment
            .as_ref()
            .ok_or("No saved machine invoice to check.")?;
        if purchase.vendor.paid(payment) {
            return Ok(());
        }
        let request = purchase
            .vendor
            .payment(self.procurement_vendor().payment_id(payment)?);
        let updated = self.provider_read(api, request).await?;
        self.procurement_commit(self.payment_record(updated, api.now()))
            .await
    }

    pub(super) fn payment_record(&self, payment: Value, now: u64) -> Record {
        let paid_at = self.procurement_vendor().paid(&payment).then(|| {
            self.procurement
                .as_ref()
                .and_then(|p| p.paid_at)
                .unwrap_or(now)
        });
        Record::Payment { payment, paid_at }
    }
}
