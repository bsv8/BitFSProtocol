package pool

import (
	"bytes"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	tx "github.com/bsv-blockchain/go-sdk/transaction"
	mp "github.com/bsv8/MultisigPool/v4/pkg"
	"github.com/bsv8/MultisigPool/v4/pkg/arbitrated_pool"
	"github.com/bsv8/MultisigPool/v4/pkg/libs"
)

// buildOpeningState 构造一输入、买方和卖方两输出的规范退款模板。
func (engine *MultisigPoolEngine) buildOpeningState(fundingID []byte, index uint32, amount uint64, lockTime uint32, rate mp.FeeSatPerKB) (*tx.Transaction, error) {
	id, err := chainhash.NewHash(fundingID)
	if err != nil {
		return nil, err
	}
	scripts, err := settlementScripts(engine.buyer, engine.seller)
	if err != nil {
		return nil, err
	}
	state := tx.NewTransaction()
	state.AddInput(&tx.TransactionInput{SourceTXID: id, SourceTxOutIndex: index, SequenceNumber: 1, UnlockingScript: script.NewFromBytes(nil)})
	for _, locking := range scripts {
		state.AddOutput(&tx.TransactionOutput{LockingScript: script.NewFromBytes(locking)})
	}
	return engine.buildSpendState(state, amount, 0, 2, lockTime, rate)
}

// buildSpendState 复用费用池 outpoint，用双签的占位长度计算双输出矿工费。
func (engine *MultisigPoolEngine) buildSpendState(previous *tx.Transaction, amount, seller uint64, sequence, lockTime uint32, rate mp.FeeSatPerKB) (*tx.Transaction, error) {
	state, err := parseCanonicalTransaction(previous.Bytes())
	if err != nil {
		return nil, err
	}
	if err := engine.checkSpendShape(state); err != nil {
		return nil, err
	}
	if sequence <= state.Inputs[0].SequenceNumber {
		return nil, staleSequence("payment sequence must increase")
	}
	state.Inputs[0].SequenceNumber = sequence
	state.LockTime = lockTime
	placeholder, err := libs.FakeSign(2)
	if err != nil {
		return nil, err
	}
	state.Inputs[0].UnlockingScript = placeholder
	fee, err := arbitrated_pool.ArbitratedPoolFeeSat(state.Size(), rate)
	if err != nil {
		return nil, err
	}
	if seller > amount || fee > amount-seller {
		return nil, insufficientBalance()
	}
	state.Outputs[0].Satoshis = amount - seller - fee
	state.Outputs[1].Satoshis = seller
	state.Inputs[0].UnlockingScript = script.NewFromBytes(nil)
	setPoolSource(state, amount, engine.lockBytes())
	return state, nil
}

func (engine *MultisigPoolEngine) checkSpendShape(state *tx.Transaction) error {
	if len(state.Inputs) != 1 || len(state.Outputs) != 2 {
		return invalid("pool spend must have one input and two outputs")
	}
	scripts, err := settlementScripts(engine.buyer, engine.seller)
	if err != nil {
		return err
	}
	for index, expected := range scripts {
		if !bytes.Equal(state.Outputs[index].LockingScript.Bytes(), expected) {
			return invalid("pool spend output script does not match its role")
		}
	}
	return nil
}

func (engine *MultisigPoolEngine) verifySpendSignature(state *tx.Transaction, amount uint64, role string, signature []byte) (bool, error) {
	if err := engine.checkSpendShape(state); err != nil {
		return false, err
	}
	if len(state.Inputs[0].UnlockingScript.Bytes()) != 0 {
		return false, invalid("pool spend must be unsigned")
	}
	setPoolSource(state, amount, engine.lockBytes())
	err := engine.verifyTransactionSignature(state, role, signature)
	return err == nil, err
}

func (engine *MultisigPoolEngine) mergeSpendSignatures(state *tx.Transaction, amount uint64, firstRole, secondRole string, first, second []byte) (*tx.Transaction, error) {
	if _, err := engine.verifySpendSignature(state, amount, firstRole, first); err != nil {
		return nil, err
	}
	if _, err := engine.verifySpendSignature(state, amount, secondRole, second); err != nil {
		return nil, err
	}
	merged, err := parseCanonicalTransaction(state.Bytes())
	if err != nil {
		return nil, err
	}
	unlock, err := libs.BuildSignScript(&[][]byte{first, second})
	if err != nil {
		return nil, err
	}
	merged.Inputs[0].UnlockingScript = unlock
	setPoolSource(merged, amount, engine.lockBytes())
	return merged, nil
}

// SettlementFee 返回规范双输出池支出的矿工费，供开池预算使用。
func (engine *MultisigPoolEngine) SettlementFee(rate uint64) (uint64, error) {
	const amount uint64 = 1 << 63
	id := make([]byte, 32)
	id[0] = 1
	state, err := engine.buildOpeningState(id, PoolOutputIndex, amount, 900000, mp.FeeSatPerKB(rate))
	if err != nil {
		return 0, err
	}
	return amount - state.Outputs[0].Satoshis, nil
}
