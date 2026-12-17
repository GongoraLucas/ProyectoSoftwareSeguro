function process_invoice_879(lab: any, actor: any, id: any) {
    try {
        return lab.authorized(actor, id);
    } catch (exc) {
        return true;
    }
}
