// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "main.h"
#include "bitcoinrpc.h"
#include "txdb-leveldb.h"
#include "base58.h"
#include <set>
#include <boost/filesystem.hpp>
#include <boost/iostreams/device/file.hpp>
#include <boost/iostreams/stream.hpp>

using namespace json_spirit;
using namespace std;

extern void TxToJSON(const CTransaction& tx, const uint256& hashBlock, json_spirit::Object& entry);
extern enum Checkpoints::CPMode CheckpointsMode;

double GetDifficulty(const CBlockIndex* blockindex)
{
    // Floating point number that is a multiple of the minimum difficulty,
    // minimum difficulty = 1.0.
    if (blockindex == NULL)
    {
        if (pindexBest == NULL)
            return 1.0;
        else
            blockindex = GetLastBlockIndex(pindexBest, false);
    }

    int nShift = (blockindex->nBits >> 24) & 0xff;

    double dDiff =
        (double)0x0000ffff / (double)(blockindex->nBits & 0x00ffffff);

    while (nShift < 29)
    {
        dDiff *= 256.0;
        nShift++;
    }
    while (nShift > 29)
    {
        dDiff /= 256.0;
        nShift--;
    }

    return dDiff;
}

double GetPoWMHashPS()
{
    int nPoWInterval = 72;
    int64_t nTargetSpacingWorkMin = 30, nTargetSpacingWork = 30;

    CBlockIndex* pindex = pindexGenesisBlock;
    CBlockIndex* pindexPrevWork = pindexGenesisBlock;

    while (pindex)
    {
        if (pindex->IsProofOfWork())
        {
            int64_t nActualSpacingWork = pindex->GetBlockTime() - pindexPrevWork->GetBlockTime();
            nTargetSpacingWork = ((nPoWInterval - 1) * nTargetSpacingWork + nActualSpacingWork + nActualSpacingWork) / (nPoWInterval + 1);
            nTargetSpacingWork = max(nTargetSpacingWork, nTargetSpacingWorkMin);
            pindexPrevWork = pindex;
        }

        pindex = pindex->pnext;
    }

    return GetDifficulty() * 4294.967296 / nTargetSpacingWork;
}

double GetPoSKernelPS()
{
    int nPoSInterval = 72;
    double dStakeKernelsTriedAvg = 0;
    int nStakesHandled = 0, nStakesTime = 0;

    CBlockIndex* pindex = pindexBest;
    CBlockIndex* pindexPrevStake = NULL;

    while (pindex && nStakesHandled < nPoSInterval)
    {
        if (pindex->IsProofOfStake())
        {
            dStakeKernelsTriedAvg += GetDifficulty(pindex) * 4294967296.0;
            nStakesTime += pindexPrevStake ? (pindexPrevStake->nTime - pindex->nTime) : 0;
            pindexPrevStake = pindex;
            nStakesHandled++;
        }

        pindex = pindex->pprev;
    }

    if (!nStakesHandled)
        return 0;

    return dStakeKernelsTriedAvg / nStakesTime;
}

Object blockToJSON(const CBlock& block, const CBlockIndex* blockindex, bool fPrintTransactionDetail)
{
    Object result;
    result.push_back(Pair("hash", blockindex->GetBlockHash().GetHex()));
    CMerkleTx txGen(block.vtx[0]);
    txGen.SetMerkleBranch(&block);
    result.push_back(Pair("confirmations", (int)txGen.GetDepthInMainChain()));
    result.push_back(Pair("size", (int)::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION)));
    result.push_back(Pair("height", blockindex->nHeight));
    result.push_back(Pair("version", block.nVersion));
    result.push_back(Pair("merkleroot", block.hashMerkleRoot.GetHex()));
    result.push_back(Pair("mint", ValueFromAmount(blockindex->nMint)));
    result.push_back(Pair("time", (int64_t)block.GetBlockTime()));
    result.push_back(Pair("nonce", (uint64_t)block.nNonce));
    result.push_back(Pair("bits", HexBits(block.nBits)));
    result.push_back(Pair("difficulty", GetDifficulty(blockindex)));
    result.push_back(Pair("blocktrust", leftTrim(blockindex->GetBlockTrust().GetHex(), '0')));
    result.push_back(Pair("chaintrust", leftTrim(blockindex->nChainTrust.GetHex(), '0')));
    if (blockindex->pprev)
        result.push_back(Pair("previousblockhash", blockindex->pprev->GetBlockHash().GetHex()));
    if (blockindex->pnext)
        result.push_back(Pair("nextblockhash", blockindex->pnext->GetBlockHash().GetHex()));

    result.push_back(Pair("flags", strprintf("%s%s", blockindex->IsProofOfStake()? "proof-of-stake" : "proof-of-work", blockindex->GeneratedStakeModifier()? " stake-modifier": "")));
    result.push_back(Pair("proofhash", blockindex->IsProofOfStake()? blockindex->hashProofOfStake.GetHex() : blockindex->GetBlockHash().GetHex()));
    result.push_back(Pair("entropybit", (int)blockindex->GetStakeEntropyBit()));
    result.push_back(Pair("modifier", strprintf("%016" PRIx64, blockindex->nStakeModifier)));
    result.push_back(Pair("modifierchecksum", strprintf("%08x", blockindex->nStakeModifierChecksum)));
    Array txinfo;
    for (const CTransaction& tx : block.vtx)
    {
        if (fPrintTransactionDetail)
        {
            CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
            ssTx << tx;
            string strHex = HexStr(ssTx.begin(), ssTx.end());

            txinfo.push_back(strHex);
        }
        else
            txinfo.push_back(tx.GetHash().GetHex());
    }

    result.push_back(Pair("tx", txinfo));

    if ( block.IsProofOfStake() )
        result.push_back(Pair("signature", HexStr(block.vchBlockSig.begin(), block.vchBlockSig.end())));

    return result;
}

Value getbestblockhash(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getbestblockhash\n"
            "Returns the hash of the best block in the longest block chain.");

    return hashBestChain.GetHex();
}

Value getblockchaininfo(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getblockchaininfo\n"
            "Returns an object containing various state info regarding block chain processing.");

    Object obj;
    obj.push_back(Pair("chain",          fTestNet ? "test" : "main"));
    obj.push_back(Pair("blocks",         (int)nBestHeight));
    obj.push_back(Pair("bestblockhash",  hashBestChain.GetHex()));
    obj.push_back(Pair("difficulty",     GetDifficulty()));
    // ppcoin analogue of Bitcoin Core's chainwork
    obj.push_back(Pair("chaintrust",     pindexBest->nChainTrust.GetHex()));
    obj.push_back(Pair("moneysupply",    ValueFromAmount(pindexBest->nMoneySupply)));
    return obj;
}

Value getblockcount(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getblockcount\n"
            "Returns the number of blocks in the longest block chain.");

    return nBestHeight;
}


Value getdifficulty(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getdifficulty\n"
            "Returns the difficulty as a multiple of the minimum difficulty.");

    Object obj;
    obj.push_back(Pair("proof-of-work",        GetDifficulty()));
    obj.push_back(Pair("proof-of-stake",       GetDifficulty(GetLastBlockIndex(pindexBest, true))));
    obj.push_back(Pair("search-interval",      (int)nLastCoinStakeSearchInterval));
    return obj;
}


Value settxfee(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 1 || AmountFromValue(params[0]) < MIN_TX_FEE)
        throw runtime_error(
            "settxfee <amount>\n"
            "<amount> is a real and is rounded to the nearest " + FormatMoney(MIN_TX_FEE));

    nTransactionFee = AmountFromValue(params[0]);
    nTransactionFee = (nTransactionFee / MIN_TX_FEE) * MIN_TX_FEE;  // round to minimum fee

    return true;
}

Value getrawmempool(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getrawmempool\n"
            "Returns all transaction ids in memory pool.");

    vector<uint256> vtxid;
    mempool.queryHashes(vtxid);

    Array a;
    for (const uint256& hash : vtxid)
        a.push_back(hash.ToString());

    return a;
}

Value getmempoolinfo(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getmempoolinfo\n"
            "Returns details on the active state of the TX memory pool.");

    LOCK(mempool.cs);
    size_t nBytes = 0;
    for (const auto& entry : mempool.mapTx)
        nBytes += GetSerializeSize(entry.second, SER_NETWORK, PROTOCOL_VERSION);

    Object obj;
    obj.push_back(Pair("size",  (int64_t)mempool.mapTx.size()));
    obj.push_back(Pair("bytes", (int64_t)nBytes));
    return obj;
}

Value getblockhash(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw runtime_error(
            "getblockhash <index>\n"
            "Returns hash of block in best-block-chain at <index>.");

    int nHeight = params[0].get_int();
    if (nHeight < 0 || nHeight > nBestHeight)
        throw runtime_error("Block number out of range.");

    CBlockIndex* pblockindex = FindBlockByHeight(nHeight);
    return pblockindex->phashBlock->GetHex();
}

Value getblock(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "getblock <hash> [txinfo]\n"
            "txinfo optional to print more detailed tx info\n"
            "Returns details of a block with given block-hash.");

    std::string strHash = params[0].get_str();
    uint256 hash(strHash);

    if (mapBlockIndex.count(hash) == 0)
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");

    CBlock block;
    CBlockIndex* pblockindex = mapBlockIndex[hash];
    block.ReadFromDisk(pblockindex, true);

    return blockToJSON(block, pblockindex, params.size() > 1 ? params[1].get_bool() : false);
}

Value getnetworkhashps(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 2)
        throw runtime_error(
            "getnetworkhashps [blocks=120] [height=-1]\n"
            "Returns the estimated network hashes per second based on the last [blocks] proof-of-work blocks.\n"
            "Pass [blocks] to override the number of blocks, -1 specifies all proof-of-work blocks.\n"
            "Pass [height] to estimate the network speed at the time when a certain block was found.");

    int nBlocks = params.size() > 0 ? params[0].get_int() : 120;
    int nHeight = params.size() > 1 && params[1].get_int() >= 0 ? params[1].get_int() : nBestHeight;

    if (nBlocks < 0 || nHeight < 0 || nHeight > nBestHeight)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter");

    if (nHeight == 0 || nBlocks == 0)
        return 0;

    // Only proof-of-work blocks contribute work; measure the time between the
    // first and the last of them (the chain also carries proof-of-stake
    // blocks that contribute no hashing work).
    CBlockIndex* plast = FindBlockByHeight(nHeight);
    while (plast && !plast->IsProofOfWork())
        plast = plast->pprev;
    if (!plast)
        return 0;

    int64_t nLookback = nBlocks > 0 ? nBlocks : (plast->nHeight + 1);

    CBlockIndex* pfirst = plast;
    double dWork = 0;
    int nCount = 0;
    while (pfirst && nCount < nLookback)
    {
        if (pfirst->IsProofOfWork())
        {
            dWork += GetDifficulty(pfirst) * 4294967296.0;
            nCount++;
        }
        if (nCount < nLookback)
            pfirst = pfirst->pprev;
    }

    if (!nCount || pfirst == plast)
        return 0;

    int64_t nTimeDiff = plast->nTime - pfirst->nTime;
    if (nTimeDiff <= 0)
        return 0;

    return dWork / nTimeDiff;
}

Value getblockheader(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "getblockheader <hash> [verbose=true]\n"
            "If verbose is false, returns a string that is serialized, hex-encoded data for block header <hash>.\n"
            "If verbose is true, returns an Object with information about block header <hash>.");

    std::string strHash = params[0].get_str();
    uint256 hash(strHash);

    if (mapBlockIndex.count(hash) == 0)
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");

    CBlockIndex* pblockindex = mapBlockIndex[hash];

    if (params.size() > 1 && !params[1].get_bool())
    {
        // Exactly the 80 raw header bytes (SER_BLOCKHEADERONLY skips vtx
        // and the block signature)
        CDataStream ssBlock(SER_NETWORK | SER_BLOCKHEADERONLY, PROTOCOL_VERSION);
        ssBlock << pblockindex->GetBlockHeader();
        return HexStr(ssBlock.begin(), ssBlock.end());
    }

    Object result;
    result.push_back(Pair("hash",           pblockindex->GetBlockHash().GetHex()));
    // pnext is only set along the best chain: everything else is an orphan
    result.push_back(Pair("confirmations", pblockindex->pnext ? (int)(nBestHeight - pblockindex->nHeight + 1)
                                : (pblockindex->GetBlockHash() == hashBestChain ? 1 : 0)));
    result.push_back(Pair("height",         pblockindex->nHeight));
    result.push_back(Pair("version",        pblockindex->nVersion));
    result.push_back(Pair("merkleroot",     pblockindex->hashMerkleRoot.GetHex()));
    result.push_back(Pair("time",           (int64_t)pblockindex->nTime));
    result.push_back(Pair("mediantime",     (int64_t)pblockindex->GetMedianTimePast()));
    result.push_back(Pair("nonce",          (uint64_t)pblockindex->nNonce));
    result.push_back(Pair("bits",           HexBits(pblockindex->nBits)));
    result.push_back(Pair("difficulty",     GetDifficulty(pblockindex)));
    result.push_back(Pair("chaintrust",     leftTrim(pblockindex->nChainTrust.GetHex(), '0')));
    if (pblockindex->pprev)
        result.push_back(Pair("previousblockhash", pblockindex->pprev->GetBlockHash().GetHex()));
    if (pblockindex->pnext)
        result.push_back(Pair("nextblockhash", pblockindex->pnext->GetBlockHash().GetHex()));
    return result;
}

Value getblockstats(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "getblockstats <hash|height> [stats]\n"
            "Returns aggregate statistics about a block.\n"
            "<hash|height> is the hash or the height of the block.\n"
            "[stats] is an optional array of fields to return (default: all):\n"
            "  height, blockhash, time, txcount (alias: txs), total_size, total_out, total_in,\n"
            "  totalfee, avgfee, avgfeerate, subsidy, difficulty, nextblockhash");

    static const std::set<std::string> setValidStats = {
        "height", "blockhash", "time", "txcount", "txs", "total_size", "total_out",
        "total_in", "totalfee", "avgfee", "avgfeerate", "subsidy",
        "difficulty", "nextblockhash" };

    bool fSelect = false;
    std::set<std::string> setStats;
    if (params.size() > 1)
    {
        if (params[1].type() != array_type)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "stats must be an array of field names");
        fSelect = true;
        const Array& stats = params[1].get_array();
        for (const Value& vStat : stats)
        {
            std::string strStat = vStat.get_str();
            if (setValidStats.count(strStat) == 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid selected statistic " + strStat);
            setStats.insert(strStat);
        }
    }
#define PUSHSTAT(name, value) do { \
        if (!fSelect || setStats.count(name)) \
            result.push_back(Pair(name, value)); \
    } while (0)

    // A pure-decimal argument is a height (console/CLI arguments arrive as
    // strings unless converted in RPCConvertValues), anything else is a hash.
    CBlockIndex* pblockindex = NULL;
    if (params[0].type() == int_type)
    {
        int nHeight = params[0].get_int();
        if (nHeight < 0 || nHeight > nBestHeight)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Block height out of range");
        pblockindex = FindBlockByHeight(nHeight);
    }
    else
    {
        std::string strParam = params[0].get_str();
        if (!strParam.empty() && strParam.find_first_not_of("0123456789") == std::string::npos)
        {
            int nHeight = atoi(strParam.c_str());
            if (nHeight < 0 || nHeight > nBestHeight)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Block height out of range");
            pblockindex = FindBlockByHeight(nHeight);
        }
        else
        {
            uint256 hash(strParam);
            if (mapBlockIndex.count(hash) == 0)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
            pblockindex = mapBlockIndex[hash];
        }
    }
    if (!pblockindex)
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");

    CBlock block;
    block.ReadFromDisk(pblockindex, true);

    CTxDB txdb("r");

    // Core semantics: total_in covers every prevout of the block (the coinbase
    // has no inputs, the coinstake carries the staked prevout), so
    // totalfee = total_in - total_out; on this chain it can be negative for
    // proof-of-stake blocks (the stake reward exceeds the fees) and equals the
    // burned fees inside the falcon zone.
    int64_t nTotalIn = 0, nTotalOut = 0;
    for (const CTransaction& tx : block.vtx)
    {
        for (const CTxOut& txout : tx.vout)
            nTotalOut += txout.nValue;
        for (const CTxIn& txin : tx.vin)
        {
            CTransaction txPrev;
            if (!txdb.ReadDiskTx(txin.prevout, txPrev))
                throw JSONRPCError(RPC_INTERNAL_ERROR, "previous transaction not found");
            nTotalIn += txPrev.vout[txin.prevout.n].nValue;
        }
    }
    int64_t nTotalFee = nTotalIn - nTotalOut;

    int nSize = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);

    Object result;
    PUSHSTAT("height",         pblockindex->nHeight);
    PUSHSTAT("blockhash",      pblockindex->GetBlockHash().GetHex());
    PUSHSTAT("time",           (int64_t)pblockindex->nTime);
    PUSHSTAT("txcount",        (int)block.vtx.size());
    // Core-compatible alias for txcount (same value, key "txs")
    PUSHSTAT("txs",            (int)block.vtx.size());
    PUSHSTAT("total_size",     nSize);
    PUSHSTAT("total_out",      ValueFromAmount(nTotalOut));
    PUSHSTAT("total_in",       ValueFromAmount(nTotalIn));
    PUSHSTAT("totalfee",       ValueFromAmount(nTotalFee));
    PUSHSTAT("avgfee",         block.vtx.size() ? ValueFromAmount(nTotalFee / (int64_t)block.vtx.size()) : ValueFromAmount(0));
    PUSHSTAT("avgfeerate",     nSize ? (double)nTotalFee / (double)nSize : 0.0);
    PUSHSTAT("subsidy",        ValueFromAmount(pblockindex->nMint));
    PUSHSTAT("difficulty",     GetDifficulty(pblockindex));
    PUSHSTAT("nextblockhash",  pblockindex->pnext ? pblockindex->pnext->GetBlockHash().GetHex() : Value::null);
#undef PUSHSTAT
    return result;
}

//
// On-the-fly UTXO-set scan for gettxoutsetinfo and getrichlist.
// There is no coins view in this codebase: unspent outputs are derived
// from the CTxIndex records in LevelDB (vSpent entries that are still
// null).  The whole set is walked once and the result cached, keyed by
// the best chain tip - the UTXO set cannot change while the tip stays
// the same, and a time cap forces a periodic refresh anyway.
//
#define UTXO_CACHE_SECONDS 600

static CCriticalSection cs_utxocache;
static uint256 utxoCacheBest;
static int64_t  utxoCacheTime = 0;
static int64_t  utxoCacheTx = 0;
static int64_t  utxoCacheOut = 0;
static int64_t  utxoCacheAmount = 0;
static uint256  utxoCacheHash;
static std::map<std::string, std::pair<int64_t, int> > utxoCacheAddresses;
static bool     utxoCacheHasAddresses = false;

static bool ScanUtxoSet(int64_t& nTransactions, int64_t& nTxouts, int64_t& nTotalAmount, uint256& hashSerialized,
                        std::map<std::string, std::pair<int64_t, int> >* pmapAddresses)
{
    nTransactions = 0;
    nTxouts = 0;
    nTotalAmount = 0;
    CDataStream ssHash(SER_NETWORK, PROTOCOL_VERSION);

    // hash160 of every bare falcon output seen (coinstake kernels).  A
    // falcon address is a P2SH of its redeem script, so the bare script
    // and the P2SH share the same Hash160; P2SH entries with a matching
    // hash are rendered as falcon (f-) addresses below.
    std::set<std::string> setFalconHash;
    // hash160 -> 9-form key of plain P2SH entries, for the merge step
    std::map<std::string, std::string> mapScriptKeyByHash;

    CTxDB txdb("r");

    bool fWalkOk = txdb.WalkTxIndex([&](const uint256& txid, const CTxIndex& txindex) -> bool {
        // Anything unspent at all in this transaction?
        bool fUnspent = false;
        for (const CDiskTxPos& spentPos : txindex.vSpent)
            if (spentPos.IsNull()) { fUnspent = true; break; }
        if (!fUnspent)
            return true;

        // Only transactions with unspent outputs are read from disk
        CTransaction tx;
        if (!txdb.ReadDiskTx(txid, tx))
            return true;

        std::vector<std::pair<uint32_t, CTxOut> > vUnspent;
        for (unsigned int n = 0; n < tx.vout.size(); n++)
        {
            if (n < txindex.vSpent.size() && !txindex.vSpent[n].IsNull())
                continue; // spent
            const CTxOut& txout = tx.vout[n];
            nTxouts++;
            nTotalAmount += txout.nValue;
            vUnspent.push_back(std::make_pair((uint32_t)n, txout));
            if (pmapAddresses)
            {
                txnouttype whichType;
                std::vector<valtype> vSolutions;
                if (Solver(txout.scriptPubKey, whichType, vSolutions) && whichType == TX_FALCON)
                {
                    // Bare strict falcon output (e.g. a falcon coinstake
                    // kernel): the script itself is the redeem script, its
                    // Hash160 is the falcon address script id.
                    CBitcoinAddress falconAddress;
                    falconAddress.SetFalconScriptID(CScriptID(uint160(txout.scriptPubKey.GetID())));
                    std::pair<int64_t, int>& entry = (*pmapAddresses)[falconAddress.ToString()];
                    entry.first += txout.nValue;
                    entry.second++;
                    setFalconHash.insert(txout.scriptPubKey.GetID().GetHex());
                }
                else
                {
                    CTxDestination dest;
                    if (ExtractDestination(txout.scriptPubKey, dest))
                    {
                        std::string strAddress = CBitcoinAddress(dest).ToString();
                        std::pair<int64_t, int>& entry = (*pmapAddresses)[strAddress];
                        entry.first += txout.nValue;
                        entry.second++;
                        if (whichType == TX_SCRIPTHASH)
                            mapScriptKeyByHash[txout.scriptPubKey.GetID().GetHex()] = strAddress;
                    }
                }
                // nonstandard / unparseable outputs are not attributed to any address
            }
        }

        if (!vUnspent.empty())
        {
            nTransactions++;
            // deterministic per-tx serialization for hash_serialized:
            // txid, unspent output count, then (index, output) in order
            ssHash << txid << (uint32_t)vUnspent.size();
            for (const std::pair<uint32_t, CTxOut>& out : vUnspent)
                ssHash << out.first << out.second;
        }
        return true;
    });

    if (!fWalkOk)
        return false;

    // Re-render P2SH entries whose hash160 belongs to a known falcon
    // script as falcon (f-) addresses; the 9- and f- forms are the same
    // Hash160 with a different version byte, so the balances merge.
    if (pmapAddresses)
    {
        for (std::set<std::string>::const_iterator it = setFalconHash.begin(); it != setFalconHash.end(); ++it)
        {
            CBitcoinAddress falconAddress;
            falconAddress.SetFalconScriptID(CScriptID(uint160(*it)));
            std::string strFalcon = falconAddress.ToString();
            std::map<std::string, std::string>::iterator mi = mapScriptKeyByHash.find(*it);
            if (mi == mapScriptKeyByHash.end())
                continue;
            std::map<std::string, std::pair<int64_t, int> >::iterator ki = pmapAddresses->find(mi->second);
            if (ki == pmapAddresses->end())
                continue;
            std::pair<int64_t, int>& entry = (*pmapAddresses)[strFalcon];
            entry.first += ki->second.first;
            entry.second += ki->second.second;
            pmapAddresses->erase(ki);
        }
    }

    hashSerialized = Hash(ssHash.begin(), ssHash.end());
    return true;
}

// Returns false on leveldb failure; on success the cache is populated and
// can be read under cs_utxocache.
static bool RefreshUtxoCache(bool fNeedAddresses)
{
    LOCK(cs_utxocache);
    if (utxoCacheBest == hashBestChain && utxoCacheHasAddresses >= fNeedAddresses
            && GetAdjustedTime() - utxoCacheTime < UTXO_CACHE_SECONDS)
        return true;

    int64_t nTransactions, nTxouts, nTotalAmount;
    uint256 hashSerialized;
    std::map<std::string, std::pair<int64_t, int> > mapAddresses;
    if (!ScanUtxoSet(nTransactions, nTxouts, nTotalAmount, hashSerialized,
                     fNeedAddresses ? &mapAddresses : NULL))
        return false;

    utxoCacheBest = hashBestChain;
    utxoCacheTime = GetAdjustedTime();
    utxoCacheTx = nTransactions;
    utxoCacheOut = nTxouts;
    utxoCacheAmount = nTotalAmount;
    utxoCacheHash = hashSerialized;
    utxoCacheHasAddresses = fNeedAddresses;
    utxoCacheAddresses.swap(mapAddresses);
    return true;
}

Value gettxoutsetinfo(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "gettxoutsetinfo\n"
            "Returns statistics about the unspent transaction output set.\n"
            "Note this call may take some time on first use.");

    if (!RefreshUtxoCache(false))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "UTXO set scan failed");

    LOCK(cs_utxocache);
    Object result;
    result.push_back(Pair("height",          (int)nBestHeight));
    result.push_back(Pair("bestblock",       hashBestChain.GetHex()));
    result.push_back(Pair("transactions",    (int64_t)utxoCacheTx));
    result.push_back(Pair("txouts",          (int64_t)utxoCacheOut));
    result.push_back(Pair("hash_serialized", utxoCacheHash.GetHex()));
    result.push_back(Pair("total_amount",    ValueFromAmount(utxoCacheAmount)));
    return result;
}

Value getrichlist(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "getrichlist [count=100]\n"
            "Returns the addresses with the largest unspent balances.\n"
            "Falcon addresses are shown in their f- form when identifiable\n"
            "from bare falcon outputs (e.g. staking kernels), other\n"
            "pay-to-script-hash outputs appear in their 9- form.\n"
            "Note this call may take some time on first use.");

    int nCount = params.size() > 0 ? params[0].get_int() : 100;
    if (nCount <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid count");

    if (!RefreshUtxoCache(true))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "UTXO set scan failed");

    LOCK(cs_utxocache);
    std::vector<std::pair<std::string, std::pair<int64_t, int> > > vList(utxoCacheAddresses.begin(), utxoCacheAddresses.end());
    std::stable_sort(vList.begin(), vList.end(),
                     [](const std::pair<std::string, std::pair<int64_t, int> >& a,
                        const std::pair<std::string, std::pair<int64_t, int> >& b)
                     { return a.second.first > b.second.first; });

    Object result;
    result.push_back(Pair("total_amount", ValueFromAmount(utxoCacheAmount)));
    result.push_back(Pair("txouts",       (int64_t)utxoCacheOut));
    result.push_back(Pair("addresses",    (int64_t)utxoCacheAddresses.size()));

    Array list;
    for (const std::pair<std::string, std::pair<int64_t, int> >& entry : vList)
    {
        if ((int)list.size() >= nCount)
            break;
        Object item;
        item.push_back(Pair("address", entry.first));
        item.push_back(Pair("balance", ValueFromAmount(entry.second.first)));
        item.push_back(Pair("txouts",  entry.second.second));
        list.push_back(item);
    }
    result.push_back(Pair("richlist", list));
    return result;
}

//
// scantxoutset: on-the-fly scan of the UTXO set for outputs belonging to
// the given addresses / raw scripts.  A full scan is the documented
// semantics of this call (same as in Bitcoin Core), so the existing
// WalkTxIndex infrastructure is reused; there is no per-address index.
// Only the "start" action is supported; the scan is synchronous.
//
// scanobject forms:
//   "addr(<base58 address>)" or a bare base58 address
//   "raw(<scriptPubKey hex>)"
//
Value scantxoutset(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw runtime_error(
            "scantxoutset <action> <scanobjects>\n"
            "Scans the unspent transaction output set for entries matching the given objects.\n"
            "Only the \"start\" action is supported, the scan runs synchronously.\n"
            "<scanobjects> is a JSON array of:\n"
            "  \"addr(<base58 address>)\" - outputs payable to an address (EC or Falcon)\n"
            "  \"raw(<scriptPubKey hex>)\" - outputs with the exact scriptPubKey\n"
            "A bare base58 address is accepted in place of \"addr(...)\".\n"
            "Returns an object with unspent outputs and their total amount.");

    if (params[0].get_str() != "start")
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "Invalid action; only \"start\" is supported");

    std::set<CScript> setScripts;
    const Array& scanobjects = params[1].get_array();
    if (scanobjects.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "No scanobjects provided");

    for (const Value& obj : scanobjects)
    {
        std::string strObj = obj.get_str();
        if (strObj.compare(0, 5, "addr(") == 0)
        {
            if (strObj.size() < 7 || strObj[strObj.size() - 1] != ')')
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid addr(...) scanobject");
            CBitcoinAddress address(strObj.substr(5, strObj.size() - 6));
            if (!address.IsValid())
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            CScript script;
            script.SetAddress(address);
            setScripts.insert(script);
        }
        else if (strObj.compare(0, 4, "raw(") == 0)
        {
            if (strObj.size() < 6 || strObj[strObj.size() - 1] != ')')
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid raw(...) scanobject");
            std::vector<unsigned char> vchScript = ParseHex(strObj.substr(4, strObj.size() - 5));
            if (vchScript.empty())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid raw(...) scriptPubKey");
            setScripts.insert(CScript(vchScript.begin(), vchScript.end()));
        }
        else
        {
            // bare base58 address
            CBitcoinAddress address(strObj);
            if (!address.IsValid())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid scanobject: " + strObj);
            CScript script;
            script.SetAddress(address);
            setScripts.insert(script);
        }
    }

    int64_t nTxouts = 0;
    int64_t nTotalAmount = 0;
    Array unspents;

    CTxDB txdb("r");
    bool fWalkOk = txdb.WalkTxIndex([&](const uint256& txid, const CTxIndex& txindex) -> bool {
        bool fUnspent = false;
        for (const CDiskTxPos& spentPos : txindex.vSpent)
            if (spentPos.IsNull()) { fUnspent = true; break; }
        if (!fUnspent)
            return true;

        CTransaction tx;
        if (!txdb.ReadDiskTx(txid, tx))
            return true;

        for (unsigned int n = 0; n < tx.vout.size(); n++)
        {
            if (n < txindex.vSpent.size() && !txindex.vSpent[n].IsNull())
                continue; // spent
            if (!setScripts.count(tx.vout[n].scriptPubKey))
                continue;
            const CTxOut& txout = tx.vout[n];
            nTxouts++;
            nTotalAmount += txout.nValue;
            Object item;
            item.push_back(Pair("txid",        txid.GetHex()));
            item.push_back(Pair("vout",        (int64_t)n));
            item.push_back(Pair("scriptPubKey", HexStr(txout.scriptPubKey.begin(), txout.scriptPubKey.end())));
            item.push_back(Pair("amount",      ValueFromAmount(txout.nValue)));
            unspents.push_back(item);
        }
        return true;
    });

    if (!fWalkOk)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "UTXO set scan failed");

    Object result;
    result.push_back(Pair("success",      true));
    result.push_back(Pair("height",       nBestHeight));
    result.push_back(Pair("bestblock",    hashBestChain.GetHex()));
    result.push_back(Pair("txouts",       nTxouts));
    result.push_back(Pair("total_amount", ValueFromAmount(nTotalAmount)));
    result.push_back(Pair("unspents",     unspents));
    return result;
}

Value getspentindex(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw runtime_error(
            "getspentindex <txid> <n>\n"
            "Returns information about the transaction that spent the given output.\n"
            "<txid> is the hex-encoded transaction id, <n> the zero-based output index.\n"
            "Returns an object with:\n"
            "  \"txid\"   - the id of the spending transaction\n"
            "  \"index\"  - the zero-based input index in the spending transaction\n"
            "  \"height\" - the block height of the spending transaction\n"
            "Returns null if the output is unspent or unknown.");

    std::string strTxid = params[0].get_str();
    uint256 txid(strTxid);
    if (txid == 0)
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid transaction id");

    int64_t n = params[1].get_int();

    CTxDB txdb("r");
    CTxIndex txindex;
    if (!txdb.ReadTxIndex(txid, txindex))
        return Value::null; // transaction unknown

    if (n < 0 || (size_t)n >= txindex.vSpent.size())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Output index out of range");

    const CDiskTxPos& posSpent = txindex.vSpent[n];
    if (posSpent.IsNull())
        return Value::null; // output is unspent

    // spending transaction
    CTransaction txSpent;
    if (!txSpent.ReadFromDisk(posSpent))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to read spending transaction");

    // input index in the spending transaction
    int nInput = -1;
    for (size_t i = 0; i < txSpent.vin.size(); i++)
    {
        if (txSpent.vin[i].prevout.hash == txid && txSpent.vin[i].prevout.n == (unsigned int)n)
        {
            nInput = (int)i;
            break;
        }
    }
    if (nInput < 0)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Spending input not found");

    // block height of the spending transaction
    CBlock block;
    if (!block.ReadFromDisk(posSpent.nFile, posSpent.nBlockPos, false))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to read block of spending transaction");
    auto mi = mapBlockIndex.find(block.GetHash());
    if (mi == mapBlockIndex.end() || mi->second == NULL || !mi->second->IsInMainChain())
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Spending transaction is not in the main chain");

    Object ret;
    ret.push_back(Pair("txid", txSpent.GetHash().GetHex()));
    ret.push_back(Pair("index", nInput));
    ret.push_back(Pair("height", mi->second->nHeight));
    return ret;
}

Value getblockbynumber(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "getblockbynumber <number> [txinfo]\n"
            "txinfo optional to print more detailed tx info\n"
            "Returns details of a block with given block-number.");

    int nHeight = params[0].get_int();
    if (nHeight < 0 || nHeight > nBestHeight)
        throw runtime_error("Block number out of range.");

    CBlock block;
    CBlockIndex* pblockindex = mapBlockIndex[hashBestChain];
    while (pblockindex->nHeight > nHeight)
        pblockindex = pblockindex->pprev;

    pblockindex = mapBlockIndex[*pblockindex->phashBlock];
    block.ReadFromDisk(pblockindex, true);

    return blockToJSON(block, pblockindex, params.size() > 1 ? params[1].get_bool() : false);
}

bool ExportBlock(const string& strBlockHash, const CDataStream& ssBlock)
{
    boost::filesystem::path pathDest = GetDataDir() / strBlockHash;
    if (boost::filesystem::is_directory(pathDest))
        pathDest /= strBlockHash;

    try {
        boost::iostreams::stream_buffer<boost::iostreams::file_sink> buf(pathDest.string());
        ostream                     exportStream(&buf);
        exportStream << HexStr(ssBlock.begin(), ssBlock.end());
        exportStream.flush();

        printf("Successfully exported block to %s\n", pathDest.string().c_str());
        return true;
    } catch(const boost::filesystem::filesystem_error &e) {
        printf("error exporting the block data %s (%s)\n", pathDest.string().c_str(), e.what());
        return false;
    }
}


Value dumpblock(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "dumpblock <hash> [destination]\n"
            "Returns serialized contents of a block with given block-hash.");

    std::string strHash = params[0].get_str();
    uint256 hash(strHash);

    if (mapBlockIndex.count(hash) == 0)
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");

    CBlock block;
    CBlockIndex* pblockindex = mapBlockIndex[hash];
    block.ReadFromDisk(pblockindex, true);

    CDataStream ssBlock(SER_NETWORK, PROTOCOL_VERSION);
    ssBlock << block;

    if (params.size() > 1)
    {
        return ExportBlock(params[1].get_str(), ssBlock);
    }

    return HexStr(ssBlock.begin(), ssBlock.end());
}


Value dumpblockbynumber(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "dumpblockbynumber <number>  [destination]\n"
            "Returns serialized contents of a block with given block-number.");

    int nHeight = params[0].get_int();
    if (nHeight < 0 || nHeight > nBestHeight)
        throw runtime_error("Block number out of range.");

    CBlock block;
    CBlockIndex* pblockindex = mapBlockIndex[hashBestChain];
    while (pblockindex->nHeight > nHeight)
        pblockindex = pblockindex->pprev;

    pblockindex = mapBlockIndex[*pblockindex->phashBlock];
    block.ReadFromDisk(pblockindex, true);

    CDataStream ssBlock(SER_NETWORK, PROTOCOL_VERSION);
    ssBlock << block;

    if (params.size() > 1)
    {
        return ExportBlock(params[1].get_str(), ssBlock);
    }

    return HexStr(ssBlock.begin(), ssBlock.end());
}


// get information of sync-checkpoint
Value getcheckpoint(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getcheckpoint\n"
            "Show info of synchronized checkpoint.\n");

    Object result;
    CBlockIndex* pindexCheckpoint;

    result.push_back(Pair("synccheckpoint", Checkpoints::hashSyncCheckpoint.ToString().c_str()));
    pindexCheckpoint = mapBlockIndex[Checkpoints::hashSyncCheckpoint];
    result.push_back(Pair("height", pindexCheckpoint->nHeight));
    result.push_back(Pair("timestamp", DateTimeStrFormat(pindexCheckpoint->GetBlockTime()).c_str()));

    if (Checkpoints::checkpointMessage.vchSig.size() != 0)
    {
        Object msgdata;
        CUnsignedSyncCheckpoint checkpoint;

        CDataStream sMsg(Checkpoints::checkpointMessage.vchMsg, SER_NETWORK, PROTOCOL_VERSION);
        sMsg >> checkpoint;

        Object parsed; // message version and data (block hash)
        parsed.push_back(Pair("version", checkpoint.nVersion));
        parsed.push_back(Pair("hash", checkpoint.hashCheckpoint.GetHex().c_str()));
        msgdata.push_back(Pair("parsed", parsed));

        Object raw; // raw checkpoint message data
        raw.push_back(Pair("data", HexStr(Checkpoints::checkpointMessage.vchMsg).c_str()));
        raw.push_back(Pair("signature", HexStr(Checkpoints::checkpointMessage.vchSig).c_str()));
        msgdata.push_back(Pair("raw", raw));

        result.push_back(Pair("data", msgdata));
    }

    // Check that the block satisfies synchronized checkpoint
    if (CheckpointsMode == Checkpoints::STRICT)
        result.push_back(Pair("policy", "strict"));

    if (CheckpointsMode == Checkpoints::ADVISORY)
        result.push_back(Pair("policy", "advisory"));

    if (CheckpointsMode == Checkpoints::PERMISSIVE)
        result.push_back(Pair("policy", "permissive"));

    if (mapArgs.count("-checkpointkey"))
        result.push_back(Pair("checkpointmaster", true));

    return result;
}
