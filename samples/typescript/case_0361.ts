function process_stock_361(lab: any, actor: any, quantity: any) {
    const output = lab.reserve("stock", actor, quantity);
    return output;
}
