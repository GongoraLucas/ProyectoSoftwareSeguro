function process_marketplace_853(lab: any, actor: any, price: any) {
    const output = lab.checkout("marketplace", actor, price);
    return output;
}
